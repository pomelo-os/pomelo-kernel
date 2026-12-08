// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The device registry: one list of every device the kernel knows, with its place in the
//! device tree, its bus ids and its /dev node.  `/sys` (fs/sysfs.rs), the kobject uevents
//! (syscall/netlink.rs) and the /dev symlinks are all generated FROM it.
//!
//! Two ways in:
//!  * `register()` / `unregister()`: a driver announces a device (additive, optional);
//!  * built-in collectors (`collect()`) that read the state the drivers already keep (PCI table,
//!    block layer, input/DRM/USB tables, network stack).  They keep driver edits to a minimum
//!    and mean a driver that never heard of this module still shows up.
//! `refresh()` re-collects (rate limited, or at once after `touch()`), diffs against the previous
//! list by devpath and emits "add"/"remove" uevents for the difference.

use crate::drivers::{block, input, part, pci, usb, virtio};
use crate::sync::Spinlock;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// An attribute value: fixed, or computed each time the file is read.
#[derive(Clone)]
pub enum Attr {
    S(String),
    B(Vec<u8>),
    D(Arc<dyn Fn() -> Vec<u8> + Send + Sync>),
    /// Writable (root only): value getter and a setter that validates its input.
    W(Arc<dyn Fn() -> Vec<u8> + Send + Sync>, Arc<dyn Fn(&[u8]) -> Result<(), crate::errno::Errno> + Send + Sync>),
}

impl Attr {
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Attr::S(s) => s.clone().into_bytes(),
            Attr::B(b) => b.clone(),
            Attr::D(f) => f(),
            Attr::W(f, _) => f(),
        }
    }
}

fn dynstr(f: impl Fn() -> String + Send + Sync + 'static) -> Attr {
    Attr::D(Arc::new(move || {
        let mut s = f();
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s.into_bytes()
    }))
}

#[derive(Clone)]
pub struct DeviceInfo {
    /// DEVPATH as in uevents: "/devices/pci0000:00/0000:00:03.0".
    pub path: String,
    pub subsystem: String,
    pub devtype: String,
    /// Node below /dev ("sda", "input/event0"); empty if none.
    pub devnode: String,
    pub major: u32,
    pub minor: u32,
    pub is_block: bool,
    /// Mode and group id of the /dev node.
    pub mode: u32,
    pub gid: u32,
    pub driver: String,
    /// Files below the device directory (names may contain '/', e.g. "queue/rotational").
    pub attrs: Vec<(String, Attr)>,
    /// Extra uevent variables (after DEVNAME/DEVTYPE/DRIVER).
    pub env: Vec<(String, String)>,
    /// Extra symlinks inside the device directory: (name, target devpath).
    pub links: Vec<(String, String)>,
}

impl DeviceInfo {
    pub fn new(path: &str, subsystem: &str) -> DeviceInfo {
        DeviceInfo {
            path: path.to_string(),
            subsystem: subsystem.to_string(),
            devtype: String::new(),
            devnode: String::new(),
            major: 0,
            minor: 0,
            is_block: false,
            mode: 0o660,
            gid: 0,
            driver: String::new(),
            attrs: Vec::new(),
            env: Vec::new(),
            links: Vec::new(),
        }
    }
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or("")
    }
    pub fn attr(mut self, name: &str, v: impl Into<String>) -> Self {
        let mut s: String = v.into();
        if !s.ends_with('\n') {
            s.push('\n');
        }
        self.attrs.push((name.to_string(), Attr::S(s)));
        self
    }
    pub fn dynattr(mut self, name: &str, f: impl Fn() -> String + Send + Sync + 'static) -> Self {
        self.attrs.push((name.to_string(), dynstr(f)));
        self
    }
    pub fn env(mut self, k: &str, v: impl Into<String>) -> Self {
        self.env.push((k.to_string(), v.into()));
        self
    }
    pub fn node(mut self, devnode: &str, major: u32, minor: u32, block: bool, mode: u32, gid: u32) -> Self {
        self.devnode = devnode.to_string();
        self.major = major;
        self.minor = minor;
        self.is_block = block;
        self.mode = mode;
        self.gid = gid;
        self
    }
    /// A writable attribute (`echo > file`); the getter's text gets a newline like the others.
    pub fn rwattr(
        mut self,
        name: &str,
        get: impl Fn() -> String + Send + Sync + 'static,
        set: impl Fn(&str) -> Result<(), crate::errno::Errno> + Send + Sync + 'static,
    ) -> Self {
        let r: Arc<dyn Fn() -> Vec<u8> + Send + Sync> = Arc::new(move || {
            let mut s = get();
            s.push('\n');
            s.into_bytes()
        });
        let w: Arc<dyn Fn(&[u8]) -> Result<(), crate::errno::Errno> + Send + Sync> =
            Arc::new(move |b| set(core::str::from_utf8(&b[..b.len().min(256)]).map_err(|_| crate::errno::EINVAL)?.trim()));
        self.attrs.push((name.to_string(), Attr::W(r, w)));
        self
    }
    pub fn driver(mut self, d: &str) -> Self {
        self.driver = d.to_string();
        self
    }
    pub fn devtype(mut self, d: &str) -> Self {
        self.devtype = d.to_string();
        self
    }
    pub fn link(mut self, name: &str, target: &str) -> Self {
        self.links.push((name.to_string(), target.to_string()));
        self
    }

    /// The variables of the `uevent` attribute (no ACTION/DEVPATH/SUBSYSTEM/SEQNUM, as in Linux).
    pub fn uevent_vars(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = Vec::new();
        if !self.driver.is_empty() {
            v.push(("DRIVER".into(), self.driver.clone()));
        }
        if self.major != 0 || self.is_block {
            v.push(("MAJOR".into(), self.major.to_string()));
            v.push(("MINOR".into(), self.minor.to_string()));
        }
        if !self.devnode.is_empty() {
            v.push(("DEVNAME".into(), self.devnode.clone()));
        }
        if !self.devtype.is_empty() {
            v.push(("DEVTYPE".into(), self.devtype.clone()));
        }
        v.extend(self.env.iter().cloned());
        v
    }

    /// The text of the `uevent` file.
    pub fn uevent_text(&self) -> String {
        let mut s = String::new();
        for (k, v) in self.uevent_vars() {
            s.push_str(&k);
            s.push('=');
            s.push_str(&v);
            s.push('\n');
        }
        s
    }
}

/// Buses (entries in /sys/bus); every other subsystem is a class (/sys/class).
pub fn is_bus(sub: &str) -> bool {
    matches!(sub, "pci" | "usb" | "virtio" | "platform" | "scsi" | "mmc" | "serio" | "hid" | "acpi" | "i2c" | "gpio" | "spi")
}

// ---------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------

struct State {
    list: Option<Arc<Vec<DeviceInfo>>>,
    extra: Vec<DeviceInfo>,
    last_refresh: u64,
    primed: bool,
}

static STATE: Spinlock<State> = Spinlock::new(State { list: None, extra: Vec::new(), last_refresh: 0, primed: false });
static DIRTY: AtomicBool = AtomicBool::new(true);
static GENERATION: AtomicU64 = AtomicU64::new(1);
static SEQNUM: AtomicU64 = AtomicU64::new(0);
/// (card minor, output, DRM_MODE_CONNECTOR_* type) of connectors already probed.
static CONN_TYPES: Spinlock<Vec<(u32, usize, u32)>> = Spinlock::new(Vec::new());
static DOWN: AtomicBool = AtomicBool::new(false);
static IN_REFRESH: AtomicBool = AtomicBool::new(false);

pub fn is_down() -> bool {
    DOWN.load(Ordering::Relaxed)
}

pub fn seqnum() -> u64 {
    SEQNUM.load(Ordering::Relaxed)
}
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Relaxed)
}

/// Something changed (a device appeared or went away): the next `refresh` re-collects at once.
pub fn touch() {
    DIRTY.store(true, Ordering::Relaxed);
}

/// Built-in drivers that are bound to at least one device: (module name as Linux spells it, devices bound).
/// Pomelo has no loadable modules (drivers are linked into the kernel), so this is what `/proc/modules` and
/// `/sys/module` show: the compiled-in drivers that are actually in use, sorted by name.
pub fn builtin_modules() -> Vec<(String, usize)> {
    let mut m: BTreeMap<String, usize> = BTreeMap::new();
    for d in snapshot().iter() {
        if !d.driver.is_empty() {
            *m.entry(d.driver.replace('-', "_")).or_insert(0) += 1;
        }
    }
    m.into_iter().collect()
}

/// `/proc/modules` text: `name size refcount used_by state address` (size 0, address 0: built in, not loaded).
pub fn proc_modules() -> String {
    let mut s = String::new();
    for (name, n) in builtin_modules() {
        s.push_str(&format!("{name} 0 {n} - Live 0x0000000000000000\n"));
    }
    s
}

/// A driver announces a device that the collectors do not know.
pub fn register(info: DeviceInfo) {
    let mut st = STATE.lock();
    st.extra.retain(|d| d.path != info.path);
    st.extra.push(info);
    drop(st);
    touch();
}

pub fn unregister(path: &str) {
    STATE.lock().extra.retain(|d| d.path != path);
    touch();
}

/// Timer tick: pick up changes (hot-plug) and emit their uevents.  `ticks` is rate limited inside.
pub fn on_tick() {
    pci::poll::on_tick();
    crate::acpi::on_tick();
    crate::drivers::rtc::on_tick();
    crate::drivers::gpio::on_tick();
    crate::drivers::i2c::on_tick();
    if crate::syscall::netlink::has_listeners() {
        refresh(false);
        crate::syscall::netlink::on_tick();
    }
}

/// The current device list, collected afresh if it is stale (older than one tick) or dirty.
pub fn snapshot() -> Arc<Vec<DeviceInfo>> {
    refresh(false);
    STATE.lock().list.clone().unwrap_or_default()
}

/// Shutdown: drop every cached device (the closures hold references to the drivers' objects).
pub fn shutdown() {
    DOWN.store(true, Ordering::Relaxed);
    {
        let mut st = STATE.lock();
        st.list = None;
        st.extra = Vec::new();
    }
    *CONN_TYPES.lock() = Vec::new();
    crate::fs::sysfs::shutdown();
    crate::syscall::netlink::shutdown();
}

pub fn refresh(force: bool) {
    if DOWN.load(Ordering::Relaxed) {
        return;
    }
    let now = crate::arch::pic::ticks();
    {
        let st = STATE.lock();
        let stale = st.last_refresh != now || !st.primed;
        if !force && !stale && !DIRTY.load(Ordering::Relaxed) {
            return;
        }
        // Hot-plug latency of a few ticks is fine; a sysfs walk must not recollect per file.
        if !force && st.primed && !DIRTY.load(Ordering::Relaxed) && now.wrapping_sub(st.last_refresh) < 5 {
            return;
        }
    }
    if IN_REFRESH.swap(true, Ordering::Acquire) {
        return; // a collector calls back into sysfs-ish code: do not recurse
    }
    DIRTY.store(false, Ordering::Relaxed);
    let mut fresh = collect();
    let extra = STATE.lock().extra.clone();
    fresh.extend(extra);
    // Parents before children, stable among equals.
    fresh.sort_by(|a, b| a.path.matches('/').count().cmp(&b.path.matches('/').count()).then_with(|| a.path.cmp(&b.path)));
    fresh.dedup_by(|a, b| a.path == b.path);
    let (old, primed) = {
        let st = STATE.lock();
        (st.list.clone().unwrap_or_default(), st.primed)
    };
    let old_paths: BTreeMap<&str, &DeviceInfo> = old.iter().map(|d| (d.path.as_str(), d)).collect();
    let new_paths: BTreeMap<&str, &DeviceInfo> = fresh.iter().map(|d| (d.path.as_str(), d)).collect();
    let mut events: Vec<(&str, &DeviceInfo)> = Vec::new();
    for d in fresh.iter() {
        if !old_paths.contains_key(d.path.as_str()) {
            events.push(("add", d));
        }
    }
    for d in old.iter().rev() {
        if !new_paths.contains_key(d.path.as_str()) {
            events.push(("remove", d));
        }
    }
    if !primed {
        SEQNUM.store(fresh.len() as u64, Ordering::Relaxed); // boot-time devices: no listener existed
    } else {
        for (action, d) in &events {
            emit(action, d);
        }
    }
    let changed = !primed || !events.is_empty();
    let mut st = STATE.lock();
    st.last_refresh = now;
    st.primed = true;
    if changed {
        GENERATION.fetch_add(1, Ordering::Relaxed);
        st.list = Some(Arc::new(fresh));
    } else {
        // Same devices; keep the Arc (and so the sysfs cache) but remember dynamic closures are
        // evaluated lazily anyway.
    }
    drop(st);
    IN_REFRESH.store(false, Ordering::Release);
}

/// Message in the kernel's kobject-uevent wire format.
pub fn uevent_message(action: &str, d: &DeviceInfo, seq: u64) -> Vec<u8> {
    let mut m: Vec<u8> = Vec::new();
    let mut put = |s: &str| {
        m.extend_from_slice(s.as_bytes());
        m.push(0);
    };
    put(&format!("{action}@{}", d.path));
    put(&format!("ACTION={action}"));
    put(&format!("DEVPATH={}", d.path));
    put(&format!("SUBSYSTEM={}", d.subsystem));
    for (k, v) in d.uevent_vars() {
        put(&format!("{k}={v}"));
    }
    put(&format!("SEQNUM={seq}"));
    m
}

/// Emit one uevent (`action`: add, remove, change, bind, ...).
pub fn emit(action: &str, d: &DeviceInfo) {
    if d.subsystem.is_empty() {
        return;
    }
    let seq = SEQNUM.fetch_add(1, Ordering::Relaxed) + 1;
    crate::syscall::netlink::broadcast_kernel(&uevent_message(action, d, seq));
}

/// `echo add > .../uevent`: re-emit for the device at `path` (and with "add" nothing below it).
pub fn trigger(path: &str, action: &str) -> bool {
    let list = snapshot();
    match list.iter().find(|d| d.path == path) {
        Some(d) => {
            emit(action, d);
            true
        }
        None => false,
    }
}

// ---------------------------------------------------------------------------------------------
// Helpers shared with sysfs
// ---------------------------------------------------------------------------------------------

/// "0x%04x\n"-style text and friends.
pub fn hex(v: u32, digits: usize) -> String {
    format!("0x{:0w$x}", v, w = digits)
}

/// Linux bitmap text: 64-bit words, most significant first, no leading zero words.
pub fn bitmap(words: &[u64]) -> String {
    let mut hi = words.len();
    while hi > 1 && words[hi - 1] == 0 {
        hi -= 1;
    }
    let mut s = String::new();
    for i in (0..hi.max(1)).rev() {
        let w = words.get(i).copied().unwrap_or(0);
        if s.is_empty() {
            s.push_str(&format!("{:x}", w));
        } else {
            s.push_str(&format!(" {:016x}", w));
        }
    }
    s
}

pub struct InputSnap {
    pub index: u32,
    pub name: String,
    pub phys: String,
    pub uniq: String,
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
    pub props: u32,
    pub ev: u32,
    pub key: [u64; 12],
    pub rel: u32,
    pub abs: u64,
    pub led: u32,
    pub msc: u32,
    pub sw: u32,
    pub snd: u32,
}

// ---------------------------------------------------------------------------------------------
// Collectors
// ---------------------------------------------------------------------------------------------

const MAX_DEVICES: usize = 2048;

fn pci_addr(d: &pci::Device) -> String {
    format!("0000:{:02x}:{:02x}.{}", d.bus, d.dev, d.func)
}

/// The kernel driver that would claim a PCI function (names as in Linux; for display only).
fn pci_driver(d: &pci::Device) -> &'static str {
    if !pci::is_claimed(d.bus, d.dev, d.func) {
        return "";
    }
    match (d.vendor, d.device, d.class, d.subclass) {
        (0x1af4, _, _, _) => "virtio-pci",
        (0x1234, 0x1111, _, _) => "bochs-drm",
        (0x15ad, 0x0405, _, _) => "vmwgfx",
        (0x15ad, 0x07b0, _, _) => "vmxnet3",
        (0x10ec, 0x8139, _, _) => "8139too",
        (0x10ec, 0x8168, _, _) => "r8169",
        (0x8086, _, 0x02, _) => "e1000",
        (_, _, 0x01, 0x08) => "nvme",
        (_, _, 0x01, 0x06) => "ahci",
        (_, _, 0x0c, 0x03) => "xhci_hcd",
        (_, _, 0x04, 0x03) => "snd_hda_intel",
        (0x8086, _, 0x04, 0x01) => "snd_intel8x0",
        (_, _, 0x08, 0x05) => "sdhci-pci",
        _ => "pomelo",
    }
}

pub fn relative_link(from_dir: &str, to: &str) -> String {
    let f: Vec<&str> = from_dir.split('/').filter(|s| !s.is_empty()).collect();
    let t: Vec<&str> = to.split('/').filter(|s| !s.is_empty()).collect();
    let mut i = 0;
    while i < f.len() && i < t.len() && f[i] == t[i] {
        i += 1;
    }
    let mut out = String::new();
    for _ in i..f.len() {
        out.push_str("../");
    }
    out.push_str(&t[i..].join("/"));
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    if out.is_empty() { ".".to_string() } else { out }
}

fn collect() -> Vec<DeviceInfo> {
    let mut out: Vec<DeviceInfo> = Vec::new();
    let pcis = pci::devices();
    // PCI topology: devices behind a PCI-PCI bridge live below it.
    let mut sorted = pcis.clone();
    sorted.sort_by_key(|d| (d.bus, d.dev, d.func));
    let mut bus_path: BTreeMap<u8, String> = BTreeMap::new();
    bus_path.insert(0, "/devices/pci0000:00".to_string());
    let mut pci_path: BTreeMap<(u8, u8, u8), String> = BTreeMap::new();
    let mut virtio_n = 0u32;
    // virtio PCI functions by type, in PCI order: (type, pci path, virtioN path)
    let mut virtios: Vec<(u16, String, String)> = Vec::new();
    let mut first_vga = true;
    let mut seen_domains: Vec<String> = Vec::new();
    for d in sorted.iter() {
        let parent = bus_path.get(&d.bus).cloned().unwrap_or_else(|| {
            let p = format!("/devices/pci0000:{:02x}", d.bus);
            p
        });
        if parent != "/devices/pci0000:00" && !seen_domains.contains(&parent) && parent.starts_with("/devices/pci0000:") && !bus_path.values().any(|v| *v == parent) {
            seen_domains.push(parent.clone());
        }
        let addr = pci_addr(d);
        let path = format!("{parent}/{addr}");
        if d.header_type == 1 {
            let sec = d.read8(0x19);
            if sec != 0 {
                bus_path.entry(sec).or_insert(path.clone());
            }
        }
        pci_path.insert((d.bus, d.dev, d.func), path.clone());
        let dev = *d;
        let sub_v = d.read16(0x2c);
        let sub_d = d.read16(0x2e);
        let class = ((d.class as u32) << 16) | ((d.subclass as u32) << 8) | d.prog_if as u32;
        let drv = pci_driver(d);
        let mut di = DeviceInfo::new(&path, "pci")
            .driver(drv)
            .attr("vendor", hex(d.vendor as u32, 4))
            .attr("device", hex(d.device as u32, 4))
            .attr("subsystem_vendor", hex(sub_v as u32, 4))
            .attr("subsystem_device", hex(sub_d as u32, 4))
            .attr("class", hex(class, 6))
            .attr("revision", hex(d.revision as u32, 2))
            .attr("irq", dev.read8(0x3c).to_string())
            .attr("numa_node", "-1")
            .attr("enable", if pci::is_claimed(d.bus, d.dev, d.func) { "1" } else { "0" })
            .attr("d3cold_allowed", "0")
            .attr("msi_bus", "1")
            .attr("local_cpus", "1")
            .attr("local_cpulist", "0")
            .attr("modalias", format!("pci:v{:08X}d{:08X}sv{:08X}sd{:08X}bc{:02X}sc{:02X}i{:02X}", d.vendor, d.device, sub_v, sub_d, d.class, d.subclass, d.prog_if));
        if d.class == 0x03 && d.subclass == 0 {
            di = di.attr("boot_vga", if first_vga { "1" } else { "0" });
            first_vga = false;
        }
        di.attrs.push((
            "resource".into(),
            Attr::D(Arc::new(move || {
                let mut s = String::new();
                for i in 0..6u8 {
                    match dev.bar(i) {
                        Some(pci::Bar::Memory { addr, size, prefetchable }) if size > 0 => {
                            let flags = 0x200u64 | if prefetchable { 0x1000 } else { 0 };
                            s.push_str(&format!("0x{:016x} 0x{:016x} 0x{:016x}\n", addr, addr + size - 1, flags));
                        }
                        Some(pci::Bar::Io { port, size }) if size > 0 => {
                            s.push_str(&format!("0x{:016x} 0x{:016x} 0x0000000000000101\n", port, port as u64 + size as u64 - 1));
                        }
                        _ => s.push_str("0x0000000000000000 0x0000000000000000 0x0000000000000000\n"),
                    }
                }
                s.into_bytes()
            })),
        ));
        di.attrs.push((
            "config".into(),
            Attr::D(Arc::new(move || {
                // 4096 bytes when ECAM reaches this function, else the 256 legacy bytes.
                let len: u16 = if pci::ecam::covers(dev.seg, dev.bus) { 4096 } else { 256 };
                let mut v = Vec::with_capacity(len as usize);
                for off in (0..len).step_by(4) {
                    v.extend_from_slice(&dev.cfg_read32(off).to_le_bytes());
                }
                v
            })),
        ));
        if pci::poll::aer_has(&dev) {
            for (name, kind) in [("aer_dev_correctable", 0u8), ("aer_dev_nonfatal", 1), ("aer_dev_fatal", 2)] {
                di.attrs.push((
                    name.into(),
                    Attr::D(Arc::new(move || {
                        let c = pci::poll::aer_counters(&dev).unwrap_or_default();
                        let mut s = String::new();
                        let _ = if kind == 0 { pci::aer::format_cor(&c, &mut s) } else { pci::aer::format_unc(&c, kind == 2, &mut s) };
                        s.into_bytes()
                    })),
                ));
            }
        }
        if let Some(p) = dev.pcie() {
            if p.has_link {
                let n = |f: fn(&pci::caps::Pcie) -> String| {
                    let d = dev;
                    Attr::D(Arc::new(move || {
                        let mut s = d.pcie().map(|p| f(&p)).unwrap_or_default();
                        s.push('\n');
                        s.into_bytes()
                    }))
                };
                di.attrs.push(("current_link_speed".into(), n(|p| pci::caps::speed_name(p.cur_speed()).to_string())));
                di.attrs.push(("max_link_speed".into(), n(|p| pci::caps::speed_name(p.max_speed()).to_string())));
                di.attrs.push(("current_link_width".into(), n(|p| p.cur_width().to_string())));
                di.attrs.push(("max_link_width".into(), n(|p| p.max_width().to_string())));
            }
        }
        if let Some(st) = pci::caps::pm_state(&dev) {
            di.attrs.push((
                "power_state".into(),
                Attr::D(Arc::new(move || {
                    let s = pci::caps::pm_state(&dev).unwrap_or(0);
                    format!("{}\n", pci::caps::power_name(s)).into_bytes()
                })),
            ));
            let _ = st;
        }
        di.env.push(("PCI_CLASS".into(), format!("{:X}", class)));
        di.env.push(("PCI_ID".into(), format!("{:04X}:{:04X}", d.vendor, d.device)));
        di.env.push(("PCI_SUBSYS_ID".into(), format!("{:04X}:{:04X}", sub_v, sub_d)));
        di.env.push(("PCI_SLOT_NAME".into(), addr.clone()));
        di.env.push(("MODALIAS".into(), format!("pci:v{:08X}d{:08X}sv{:08X}sd{:08X}bc{:02X}sc{:02X}i{:02X}", d.vendor, d.device, sub_v, sub_d, d.class, d.subclass, d.prog_if)));
        out.push(di);
        if let Some(kind) = virtio::device_type(d) {
            let vp = format!("{path}/virtio{virtio_n}");
            let drv = match kind {
                1 => "virtio_net",
                2 => "virtio_blk",
                3 => "virtio_console",
                4 => "virtio_rng",
                16 => "virtio_gpu",
                18 => "virtio_input",
                _ => "",
            };
            let vend = d.vendor as u32;
            out.push(
                DeviceInfo::new(&vp, "virtio")
                    .driver(drv)
                    .attr("device", hex(kind as u32, 4))
                    .attr("vendor", hex(vend, 4))
                    .attr("status", "0x0000000f")
                    .env("MODALIAS", format!("virtio:d{:08X}v{:08X}", kind, vend))
                    .attr("modalias", format!("virtio:d{:08X}v{:08X}", kind, vend))
                    .link("device", &path),
            );
            virtios.push((kind, path.clone(), vp));
            virtio_n += 1;
        }
    }
    for dom in seen_domains {
        let _ = dom; // a bus without a known bridge keeps its own (implicit) directory
    }

    let find_pci = |class: u8, sub: u8, nth: usize| -> Option<String> {
        sorted.iter().filter(|d| d.class == class && d.subclass == sub).nth(nth).and_then(|d| pci_path.get(&(d.bus, d.dev, d.func)).cloned())
    };
    let virt_of = |kind: u16, nth: usize| -> Option<String> { virtios.iter().filter(|v| v.0 == kind).nth(nth).map(|v| v.2.clone()) };

    let usb_map = collect_usb(&mut out, &pci_path, &sorted);
    collect_block(&mut out, &find_pci, &virt_of);
    collect_net(&mut out, &find_pci, &virt_of);
    collect_input(&mut out, &virt_of, &usb_map);
    collect_drm(&mut out, &pci_path);
    collect_misc(&mut out, &find_pci, &pci_path);
    if out.len() > MAX_DEVICES {
        out.truncate(MAX_DEVICES);
    }
    out
}

// ---- block ------------------------------------------------------------------------------------

fn collect_block(out: &mut Vec<DeviceInfo>, find_pci: &dyn Fn(u8, u8, usize) -> Option<String>, virt_of: &dyn Fn(u16, usize) -> Option<String>) {
    let devs = block::devices();
    let names = block::node_names();
    let infos = part::proc_partinfo();
    let (mut n_virtio, mut n_nvme, mut n_sata, mut n_usb, mut n_mmc) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let usb_ifaces: Vec<String> = out.iter().filter(|d| d.subsystem == "usb" && d.devtype == "usb_interface" && d.attrs.iter().any(|(k, v)| k == "bInterfaceClass" && matches!(v, Attr::S(s) if s.trim() == "08"))).map(|d| d.path.clone()).collect();
    // None: the disk is not (or no longer) visible, e.g. a USB disk whose interface went away.
    let mut paths: Vec<Option<String>> = Vec::new();
    for (i, d) in devs.iter().enumerate() {
        let name = &names[i];
        let info_line = infos.lines().find(|l| l.split(' ').next() == Some(name.as_str()));
        let hw = d.name().to_string();
        let path = if info_line.is_some() {
            let parent = names.iter().enumerate().filter(|(j, n)| name.starts_with(n.as_str()) && *n != name && *j < paths.len() && !infos.lines().any(|l| l.split(' ').next() == Some(n.as_str()))).max_by_key(|(_, n)| n.len());
            match parent {
                Some((j, _)) => match &paths[j] {
                    Some(p) => format!("{p}/{name}"),
                    None => {
                        paths.push(None);
                        continue;
                    }
                },
                None => format!("/devices/virtual/block/{name}"),
            }
        } else if hw.starts_with("virtio-blk") {
            n_virtio += 1;
            match virt_of(2, n_virtio - 1) {
                Some(p) => format!("{p}/block/{name}"),
                None => format!("/devices/virtual/block/{name}"),
            }
        } else if hw.starts_with("nvme") {
            n_nvme += 1;
            match find_pci(1, 8, 0) {
                Some(p) => format!("{p}/nvme/nvme0/{name}"),
                None => format!("/devices/virtual/block/{name}"),
            }
        } else if hw.starts_with("sata") {
            n_sata += 1;
            let k = n_sata - 1;
            match find_pci(1, 6, 0) {
                Some(p) => format!("{p}/ata{}/host{k}/target{k}:0:0/{k}:0:0:0/block/{name}", k + 1),
                None => format!("/devices/virtual/block/{name}"),
            }
        } else if hw.starts_with("usb-") {
            n_usb += 1;
            let k = 100 + n_usb - 1;
            match usb_ifaces.get(n_usb - 1) {
                Some(p) => format!("{p}/host{k}/target{k}:0:0/{k}:0:0:0/block/{name}"),
                None => {
                    paths.push(None);
                    continue;
                }
            }
        } else if hw.starts_with("mmcblk") {
            n_mmc += 1;
            match find_pci(8, 5, n_mmc - 1) {
                Some(p) => format!("{p}/mmc_host/mmc{}/mmc{}:0001/block/{name}", n_mmc - 1, n_mmc - 1),
                None => format!("/devices/virtual/block/{name}"),
            }
        } else {
            format!("/devices/virtual/block/{name}")
        };
        paths.push(Some(path.clone()));
        let rdev = part::rdev(i);
        let (major, minor) = ((rdev >> 8) as u32, (rdev & 0xff) as u32);
        let dd = d.clone();
        let mut di = DeviceInfo::new(&path, "block").node(name, major, minor, true, 0o660, 6);
        di.devtype = if info_line.is_some() { "partition" } else { "disk" }.to_string();
        let dd2 = dd.clone();
        di = di
            .dynattr("size", move || dd2.capacity_sectors().to_string())
            .attr("ro", if d.read_only() { "1" } else { "0" })
            .attr("removable", if hw.starts_with("usb-") { "1" } else { "0" })
            .dynattr("stat", move || format!("{:>8} 0 0 0 0 0 0 0 0 0 0", dd.requests()))
            .attr("alignment_offset", "0")
            .attr("discard_alignment", "0");
        if let Some(l) = info_line {
            let f: Vec<&str> = l.split(' ').collect();
            let number: String = name.chars().rev().take_while(|c| c.is_ascii_digit()).collect::<Vec<_>>().into_iter().rev().collect();
            di = di.attr("partition", number.clone()).attr("start", f.get(2).copied().unwrap_or("0")).env("PARTN", number);
            if let Some(u) = f.get(5).filter(|u| !u.is_empty() && **u != "-") {
                di = di.env("PARTUUID", *u);
            }
            if let Some(lbl) = f.get(6).filter(|u| !u.is_empty() && **u != "-") {
                di = di.env("PARTNAME", *lbl);
            }
        } else {
            di = di
                .attr("queue/logical_block_size", "512")
                .attr("queue/physical_block_size", "512")
                .attr("queue/hw_sector_size", "512")
                .attr("queue/minimum_io_size", "512")
                .attr("queue/optimal_io_size", "0")
                .attr("queue/rotational", "0")
                .attr("queue/read_ahead_kb", "128")
                .attr("queue/nr_requests", "128")
                .attr("queue/scheduler", "[none]")
                .attr("queue/write_cache", "write back")
                .attr("queue/discard_granularity", "0")
                .attr("queue/max_sectors_kb", "512")
                .attr("queue/add_random", "0")
                .attr("ext_range", "256")
                .attr("capability", "0")
                .attr("inflight", "       0        0");
            if let Some(parent) = path.rsplit_once('/').and_then(|(p, _)| p.rsplit_once('/')).map(|(p, _)| p.to_string()) {
                if !parent.ends_with("/virtual") {
                    di = di.link("device", &parent);
                }
            }
        }
        out.push(di);
    }
}

// ---- network ----------------------------------------------------------------------------------

fn collect_net(out: &mut Vec<DeviceInfo>, find_pci: &dyn Fn(u8, u8, usize) -> Option<String>, virt_of: &dyn Fn(u16, usize) -> Option<String>) {
    let lo = DeviceInfo::new("/devices/virtual/net/lo", "net")
        .attr("address", "00:00:00:00:00:00")
        .attr("addr_len", "6")
        .attr("broadcast", "00:00:00:00:00:00")
        .attr("mtu", "65536")
        .attr("operstate", "unknown")
        .attr("carrier", "1")
        .attr("ifindex", "1")
        .attr("iflink", "1")
        .attr("type", "772")
        .attr("flags", "0x9")
        .attr("tx_queue_len", "1000")
        .attr("dev_id", "0x0")
        .attr("dev_port", "0")
        .attr("link_mode", "0")
        .attr("dormant", "0")
        .attr("name_assign_type", "3")
        .attr("addr_assign_type", "0")
        .env("INTERFACE", "lo")
        .env("IFINDEX", "1");
    out.push(lo);
    let Some(c) = crate::net::config().filter(|c| c.has_nic) else { return };
    let name = c.name.clone();
    let m = c.mac;
    let mac = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]);
    let parent = if let Some(v) = virt_of(1, 0) {
        Some(v)
    } else {
        find_pci(2, 0, 0)
    };
    let path = match &parent {
        Some(p) => format!("{p}/net/{name}"),
        None => format!("/devices/virtual/net/{name}"),
    };
    let n1 = name.clone();
    let n2 = name.clone();
    let n3 = name.clone();
    let mut di = DeviceInfo::new(&path, "net")
        .attr("address", mac)
        .attr("addr_len", "6")
        .attr("broadcast", "ff:ff:ff:ff:ff:ff")
        .attr("mtu", "1500")
        .dynattr("operstate", move || if crate::net::config().is_some_and(|c| c.link_up) { "up" } else { "down" }.to_string())
        .dynattr("carrier", move || if crate::net::config().is_some_and(|c| c.link_up) { "1" } else { "0" }.to_string())
        .attr("ifindex", "2")
        .attr("iflink", "2")
        .attr("type", "1")
        .attr("flags", "0x1003")
        .attr("tx_queue_len", "1000")
        .attr("dev_id", "0x0")
        .attr("dev_port", "0")
        .attr("link_mode", "0")
        .attr("dormant", "0")
        .attr("name_assign_type", "4")
        .attr("addr_assign_type", "0")
        .attr("speed", "1000")
        .attr("duplex", "full")
        .dynattr("driver_info", move || crate::drivers::net::info_of(&n1).unwrap_or_default())
        .env("INTERFACE", &name)
        .env("IFINDEX", "2");
    let stat = |field: &'static str| {
        move || {
            let s = crate::net::nic_stats();
            let v = match (field, s) {
                ("rx_bytes", Some(s)) => s.rx_bytes,
                ("rx_packets", Some(s)) => s.rx_frames,
                ("rx_dropped", Some(s)) => s.rx_dropped,
                ("tx_bytes", Some(s)) => s.tx_bytes,
                ("tx_packets", Some(s)) => s.tx_frames,
                ("tx_dropped", Some(s)) => s.tx_dropped,
                _ => 0,
            };
            v.to_string()
        }
    };
    for f in ["rx_bytes", "rx_packets", "rx_dropped", "tx_bytes", "tx_packets", "tx_dropped", "rx_errors", "tx_errors", "collisions", "multicast"] {
        di = di.dynattr(&format!("statistics/{f}"), stat(f));
    }
    let _ = (n2, n3);
    if parent.is_some() {
        di = di.link("device", path.rsplit_once('/').and_then(|(p, _)| p.rsplit_once('/')).map(|(p, _)| p).unwrap_or(""));
    }
    out.push(di);
}

// ---- input ------------------------------------------------------------------------------------

fn collect_input(out: &mut Vec<DeviceInfo>, virt_of: &dyn Fn(u16, usize) -> Option<String>, usb_map: &[(String, String)]) {
    let mut snaps = input::snapshots();
    snaps.extend(usb::input::snapshots());
    snaps.sort_by_key(|s| s.index);
    for s in snaps {
        let ph = s.phys.clone();
        let parent: String = if let Some(rest) = ph.strip_prefix("virtio") {
            let n: usize = rest.split('/').next().and_then(|x| x.parse().ok()).unwrap_or(0);
            virt_of(18, n).map(|v| format!("{v}/input")).unwrap_or_else(|| "/devices/virtual/input".into())
        } else if let Some(rest) = ph.strip_prefix("usb-xhci") {
            // "usb-xhci<ctrl>-<slot>/input<iface>"
            let mut it = rest.split(|c| c == '-' || c == '/');
            let (c, slot, ifn) = (it.next().and_then(|x| x.parse::<u32>().ok()), it.next().and_then(|x| x.parse::<u32>().ok()), it.next().and_then(|x| x.strip_prefix("input")).and_then(|x| x.parse::<u32>().ok()));
            let tag = format!("xhci{}-{}/{}", c.unwrap_or(0), slot.unwrap_or(0), ifn.unwrap_or(0));
            usb_map.iter().find(|(t, _)| *t == tag).map(|(_, p)| format!("{p}/input")).unwrap_or_else(|| "/devices/virtual/input".into())
        } else {
            "/devices/virtual/input".into()
        };
        let idx = s.index;
        let ipath = format!("{parent}/input{idx}");
        let key_words: Vec<u64> = s.key.to_vec();
        let caps = [
            ("ev", bitmap(&[s.ev as u64])),
            ("key", bitmap(&key_words)),
            ("rel", bitmap(&[s.rel as u64])),
            ("abs", bitmap(&[s.abs])),
            ("msc", bitmap(&[s.msc as u64])),
            ("led", bitmap(&[s.led as u64])),
            ("snd", bitmap(&[s.snd as u64])),
            ("ff", "0".to_string()),
            ("sw", bitmap(&[s.sw as u64])),
        ];
        let list = |mask: &dyn Fn(u32) -> bool, max: u32| -> String { (0..max).filter(|b| mask(*b)).map(|b| format!("{:X},", b)).collect() };
        let alias = format!(
            "input:b{:04X}v{:04X}p{:04X}e{:04X}-e{},k{},r{},a{},m{},l{},s{},f,w{}",
            s.bustype,
            s.vendor,
            s.product,
            s.version,
            list(&|b| s.ev >> b & 1 != 0, 32).trim_end_matches(','),
            list(&|b| s.key[(b / 64) as usize] >> (b % 64) & 1 != 0, 768).trim_end_matches(','),
            list(&|b| s.rel >> b & 1 != 0, 32).trim_end_matches(','),
            list(&|b| s.abs >> b & 1 != 0, 64).trim_end_matches(','),
            list(&|b| s.msc >> b & 1 != 0, 32).trim_end_matches(','),
            list(&|b| s.led >> b & 1 != 0, 32).trim_end_matches(','),
            list(&|b| s.snd >> b & 1 != 0, 32).trim_end_matches(','),
            list(&|b| s.sw >> b & 1 != 0, 32).trim_end_matches(',')
        );
        let mut di = DeviceInfo::new(&ipath, "input")
            .attr("name", s.name.clone())
            .attr("phys", s.phys.clone())
            .attr("uniq", s.uniq.clone())
            .attr("properties", format!("{:x}", s.props))
            .attr("modalias", alias.clone())
            .attr("id/bustype", format!("{:04x}", s.bustype))
            .attr("id/vendor", format!("{:04x}", s.vendor))
            .attr("id/product", format!("{:04x}", s.product))
            .attr("id/version", format!("{:04x}", s.version))
            .env("PRODUCT", format!("{:x}/{:x}/{:x}/{:x}", s.bustype, s.vendor, s.product, s.version))
            .env("NAME", format!("\"{}\"", s.name))
            .env("PHYS", format!("\"{}\"", s.phys))
            .env("UNIQ", format!("\"{}\"", s.uniq))
            .env("PROP", format!("{:x}", s.props));
        for (n, v) in &caps {
            di = di.attr(&format!("capabilities/{n}"), v.clone());
        }
        di = di.env("EV", caps[0].1.clone()).env("KEY", caps[1].1.clone());
        if s.rel != 0 {
            di = di.env("REL", caps[2].1.clone());
        }
        if s.abs != 0 {
            di = di.env("ABS", caps[3].1.clone());
        }
        if s.led != 0 {
            di = di.env("LED", caps[5].1.clone());
        }
        di = di.env("MODALIAS", alias);
        out.push(di);
        out.push(DeviceInfo::new(&format!("{ipath}/event{idx}"), "input").node(&format!("input/event{idx}"), 13, 64 + idx, false, 0o660, 104));
    }
}

// ---- drm / sound / fb / misc ------------------------------------------------------------------

fn collect_drm(out: &mut Vec<DeviceInfo>, pci_path: &BTreeMap<(u8, u8, u8), String>) {
    const TYPES: [&str; 21] = ["Unknown", "VGA", "DVI-I", "DVI-D", "DVI-A", "Composite", "SVIDEO", "LVDS", "Component", "DIN", "DP", "HDMI-A", "HDMI-B", "TV", "eDP", "Virtual", "DSI", "DPI", "Writeback", "SPI", "USB"];
    for (minor, drv, render) in crate::drivers::drm::cards() {
        let bus = drv.bus_id();
        let parent = if let Some(r) = bus.strip_prefix("pci:0000:") {
            // "bb:dd.f"
            let v: Vec<u32> = r.split(|c| c == ':' || c == '.').filter_map(|x| u32::from_str_radix(x, 16).ok()).collect();
            if v.len() == 3 { pci_path.get(&(v[0] as u8, v[1] as u8, v[2] as u8)).cloned() } else { None }
        } else {
            None
        };
        let parent = match parent {
            Some(p) => p,
            None => {
                let p = "/devices/platform/simple-framebuffer.0".to_string();
                if !out.iter().any(|d| d.path == p) {
                    out.push(DeviceInfo::new(&p, "platform").driver("simple-framebuffer").attr("modalias", "platform:simple-framebuffer"));
                }
                p
            }
        };
        let card = format!("{parent}/drm/card{minor}");
        out.push(DeviceInfo::new(&card, "drm").devtype("drm_minor").node(&format!("dri/card{minor}"), 226, minor, false, 0o660, 44).link("device", &parent));
        if render {
            out.push(DeviceInfo::new(&format!("{parent}/drm/renderD{}", 128 + minor), "drm").devtype("drm_minor").node(&format!("dri/renderD{}", 128 + minor), 226, 128 + minor, false, 0o666, 44).link("device", &parent));
        }
        let mut counts = [0u32; 21];
        for o in 0..drv.outputs().min(16) {
            // Probing may talk to the GPU: ask once per connector, not at every refresh.
            let cached = CONN_TYPES.lock().iter().find(|(m, out, _)| *m == minor && *out == o).map(|x| x.2);
            let typ = match cached {
                Some(t) => t,
                None => {
                    let t = drv.probe(o).typ;
                    CONN_TYPES.lock().push((minor, o, t));
                    t
                }
            };
            let t = (typ as usize).min(20);
            counts[t] += 1;
            let cname = format!("card{minor}-{}-{}", TYPES[t], counts[t]);
            let (d1, d2, d3, d4) = (drv.clone(), drv.clone(), drv.clone(), drv.clone());
            let di = DeviceInfo::new(&format!("{card}/{cname}"), "drm")
                .dynattr("status", move || if d1.probe(o).connected { "connected" } else { "disconnected" }.to_string())
                .dynattr("enabled", move || if d2.probe(o).connected { "enabled" } else { "disabled" }.to_string())
                .dynattr("modes", move || d3.probe(o).modes.iter().map(|m| format!("{}x{}\n", m.hdisplay, m.vdisplay)).collect::<String>())
                .attr("dpms", "On")
                .attr("connector_id", (o + 1).to_string())
                .link("device", &parent);
            let mut di = di;
            di.attrs.push(("edid".into(), Attr::D(Arc::new(move || d4.probe(o).edid.unwrap_or_default()))));
            out.push(di);
        }
    }
}

fn collect_misc(out: &mut Vec<DeviceInfo>, find_pci: &dyn Fn(u8, u8, usize) -> Option<String>, pci_path: &BTreeMap<(u8, u8, u8), String>) {
    let _ = pci_path;
    // Only what /dev really has: /dev/random is the same node type as urandom (1:9) here.
    for (name, maj, min, mode) in [("null", 1u32, 3u32, 0o666u32), ("zero", 1, 5, 0o666), ("urandom", 1, 9, 0o666)] {
        out.push(DeviceInfo::new(&format!("/devices/virtual/mem/{name}"), "mem").node(name, maj, min, false, mode, 0));
    }
    out.push(DeviceInfo::new("/devices/virtual/tty/console", "tty").node("console", 5, 1, false, 0o600, 0));
    out.push(DeviceInfo::new("/devices/virtual/misc/drvhost", "misc").node("drvhost", 10, 240, false, 0o600, 0));
    // frame buffer
    if let Some(fb) = crate::drivers::display::framebuffer() {
        let parent = out.iter().find(|d| d.subsystem == "drm" && d.devtype == "drm_minor").and_then(|d| d.path.rsplit_once("/drm/").map(|(p, _)| p.to_string()));
        let path = match parent {
            Some(p) => format!("{p}/graphics/fb0"),
            None => "/devices/virtual/graphics/fb0".to_string(),
        };
        let (w, h, st) = (fb.width, fb.height, fb.stride);
        out.push(
            DeviceInfo::new(&path, "graphics")
                .node("fb0", 29, 0, false, 0o660, 44)
                .attr("name", "pomelo-fb")
                .attr("virtual_size", format!("{w},{h}"))
                .attr("bits_per_pixel", "32")
                .attr("stride", st.to_string())
                .attr("console", "1"),
        );
    }
    // sound
    if crate::drivers::audio::present() {
        let parent = find_pci(4, 3, 0).or_else(|| find_pci(4, 1, 0));
        let base = match &parent {
            Some(p) => format!("{p}/sound/card0"),
            None => "/devices/virtual/sound/card0".to_string(),
        };
        out.push(DeviceInfo::new(&base, "sound").attr("id", "Pomelo").attr("number", "0"));
        out.push(DeviceInfo::new(&format!("{base}/controlC0"), "sound").node("snd/controlC0", 116, 0, false, 0o666, 29));
        out.push(DeviceInfo::new(&format!("{base}/pcmC0D0p"), "sound").node("snd/pcmC0D0p", 116, 16, false, 0o666, 29));
        out.push(DeviceInfo::new(&format!("{base}/pcmC0D0c"), "sound").node("snd/pcmC0D0c", 116, 24, false, 0o666, 29));
        out.push(DeviceInfo::new("/devices/virtual/sound/dsp", "sound").node("dsp", 14, 3, false, 0o666, 29));
        out.push(DeviceInfo::new("/devices/virtual/sound/mixer", "sound").node("mixer", 14, 0, false, 0o666, 29));
    }
    // cameras
    for (i, name) in usb::uvc::snapshots() {
        out.push(DeviceInfo::new(&format!("/devices/virtual/video4linux/video{i}"), "video4linux").node(&format!("video{i}"), 81, i as u32, false, 0o660, 44).attr("name", name).attr("index", "0"));
    }
    // DMI (values are placeholders: the kernel does not parse SMBIOS yet)
    out.push(
        DeviceInfo::new("/devices/virtual/dmi/id", "dmi")
            .attr("sys_vendor", "Pomelo")
            .attr("product_name", "Pomelo virtual machine")
            .attr("product_version", "1")
            .attr("board_vendor", "Pomelo")
            .attr("board_name", "Pomelo")
            .attr("bios_vendor", "Pomelo")
            .attr("bios_version", "0")
            .attr("chassis_type", "1")
            .attr("modalias", "dmi:bvnPomelo:bvr0:svnPomelo:pnPomelovirtualmachine:"),
    );
    if crate::arch::uefi::describe().starts_with("boot: UEFI") {
        out.push(DeviceInfo::new("/devices/platform/efi-framebuffer.0", "platform").driver("efi-framebuffer").attr("modalias", "platform:efi-framebuffer"));
    }
}

// ---- usb --------------------------------------------------------------------------------------

fn collect_usb(out: &mut Vec<DeviceInfo>, pci_path: &BTreeMap<(u8, u8, u8), String>, sorted: &[pci::Device]) -> Vec<(String, String)> {
    let mut map: Vec<(String, String)> = Vec::new();
    let xhcis: Vec<&pci::Device> = sorted.iter().filter(|d| d.class == 0x0c && d.subclass == 0x03 && d.prog_if == 0x30).collect();
    for c in 0..usb::controller_count() {
        let Some(devpath) = xhcis.get(c).and_then(|d| pci_path.get(&(d.bus, d.dev, d.func))).cloned() else { continue };
        let bus = c + 1;
        let root = format!("{devpath}/usb{bus}");
        out.push(
            DeviceInfo::new(&root, "usb")
                .devtype("usb_device")
                .driver("usb")
                .node(&format!("bus/usb/{bus:03}/001"), 189, (bus as u32 - 1) * 128, false, 0o664, 0)
                .attr("idVendor", "1d6b")
                .attr("idProduct", "0003")
                .attr("bcdDevice", "0703")
                .attr("product", "xHCI Host Controller")
                .attr("manufacturer", "Linux 7.3.5-pomelo xhci-hcd")
                .attr("busnum", bus.to_string())
                .attr("devnum", "1")
                .attr("speed", "5000")
                .attr("bDeviceClass", "09")
                .attr("bMaxPacketSize0", "9")
                .attr("bmAttributes", "e0")
                .attr("bMaxPower", "0mA")
                .attr("configuration", "")
                .attr("maxchild", "8")
                .attr("rx_lanes", "1")
                .attr("tx_lanes", "1")
                .attr("bDeviceSubClass", "00")
                .attr("bDeviceProtocol", "03")
                .attr("bNumConfigurations", "1")
                .attr("version", " 3.00")
                .env("BUSNUM", format!("{bus:03}"))
                .env("DEVNUM", "001")
                .env("PRODUCT", "1d6b/3/703")
                .env("TYPE", "9/0/3"),
        );
        let slots = usb::slot_list(c);
        // slot id -> devpath, parents first (slots are listed in enumeration order)
        let mut paths: BTreeMap<u8, String> = BTreeMap::new();
        for s in slots {
            let mut name = format!("{bus}-{}", s.port);
            let mut r = s.route;
            while r & 0xf != 0 {
                name.push_str(&format!(".{}", r & 0xf));
                r >>= 4;
            }
            let parent = s.parent.and_then(|p| paths.get(&p).cloned()).unwrap_or_else(|| root.clone());
            let path = format!("{parent}/{name}");
            paths.insert(s.id, path.clone());
            let i = &s.info;
            let speed = match s.speed {
                1 => "12",
                2 => "1.5",
                3 => "480",
                4 => "5000",
                _ => "10000",
            };
            let devnum = s.id as u32 + 1;
            let product = format!("{:x}/{:x}/{:x}", i.vid, i.pid, i.bcd);
            let mut d = DeviceInfo::new(&path, "usb")
                .devtype("usb_device")
                .driver("usb")
                .node(&format!("bus/usb/{bus:03}/{devnum:03}"), 189, (bus as u32 - 1) * 128 + devnum - 1, false, 0o664, 0)
                .attr("idVendor", format!("{:04x}", i.vid))
                .attr("idProduct", format!("{:04x}", i.pid))
                .attr("bcdDevice", format!("{:04x}", i.bcd))
                .attr("busnum", bus.to_string())
                .attr("devnum", devnum.to_string())
                .attr("speed", speed)
                .attr("bDeviceClass", format!("{:02x}", i.class))
                .attr("bDeviceSubClass", format!("{:02x}", i.dev_desc[5]))
                .attr("bDeviceProtocol", format!("{:02x}", i.dev_desc[6]))
                .attr("bMaxPacketSize0", i.dev_desc[7].to_string())
                .attr("bmAttributes", format!("{:02x}", i.cfg_raw.get(7).copied().unwrap_or(0x80)))
                .attr("bMaxPower", format!("{}mA", i.cfg_raw.get(8).copied().unwrap_or(50) as u32 * 2))
                .attr("configuration", "")
                .attr("maxchild", s.hub_ports.to_string())
                .attr("rx_lanes", "1")
                .attr("tx_lanes", "1")
                .attr("bNumInterfaces", format!("{:2}", i.interfaces.len()))
                .attr("bConfigurationValue", i.config_value.to_string())
                .attr("bNumConfigurations", "1")
                .attr("version", format!("{:2x}.{:02x}", i.dev_desc[3], i.dev_desc[2]))
                .env("BUSNUM", format!("{bus:03}"))
                .env("DEVNUM", format!("{devnum:03}"))
                .env("PRODUCT", product.clone())
                .env("TYPE", format!("{}/{}/{}", i.class, i.dev_desc[5], i.dev_desc[6]));
            let mut desc = i.dev_desc.to_vec();
            desc.extend_from_slice(&i.cfg_raw);
            d.attrs.push(("descriptors".into(), Attr::B(desc)));
            if !i.product.is_empty() {
                d = d.attr("product", i.product.clone());
            }
            if !i.manufacturer.is_empty() {
                d = d.attr("manufacturer", i.manufacturer.clone());
            }
            if !i.serial.is_empty() {
                d = d.attr("serial", i.serial.clone());
            }
            out.push(d);
            for ifc in i.interfaces.iter().filter(|x| x.alt == 0) {
                let ipath = format!("{path}/{name}:1.{}", ifc.number);
                let drv = match ifc.class {
                    9 => "hub",
                    3 => "usbhid",
                    2 | 0xe0 => "cdc_ether",
                    0x0e => "uvcvideo",
                    1 => "snd-usb-audio",
                    8 => "usb-storage",
                    _ => "",
                };
                let alias = format!("usb:v{:04X}p{:04X}d{:04X}dc{:02X}dsc{:02X}dp{:02X}ic{:02X}isc{:02X}ip{:02X}in{:02X}", i.vid, i.pid, i.bcd, i.class, i.dev_desc[5], i.dev_desc[6], ifc.class, ifc.subclass, ifc.proto, ifc.number);
                out.push(
                    DeviceInfo::new(&ipath, "usb")
                        .devtype("usb_interface")
                        .driver(drv)
                        .attr("bInterfaceNumber", format!("{:02x}", ifc.number))
                        .attr("bAlternateSetting", " 0")
                        .attr("bNumEndpoints", format!("{:02x}", ifc.eps.len()))
                        .attr("bInterfaceClass", format!("{:02x}", ifc.class))
                        .attr("bInterfaceSubClass", format!("{:02x}", ifc.subclass))
                        .attr("bInterfaceProtocol", format!("{:02x}", ifc.proto))
                        .attr("modalias", alias.clone())
                        .env("PRODUCT", product.clone())
                        .env("TYPE", format!("{}/{}/{}", i.class, i.dev_desc[5], i.dev_desc[6]))
                        .env("INTERFACE", format!("{}/{}/{}", ifc.class, ifc.subclass, ifc.proto))
                        .env("MODALIAS", alias),
                );
                map.push((format!("xhci{}-{}/{}", c, s.id, ifc.number), ipath.clone()));
            }
        }
    }
    map
}
