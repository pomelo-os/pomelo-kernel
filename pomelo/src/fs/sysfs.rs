// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `/sys`: a read-only, generated view of the device registry (`drivers::devreg`).
//!
//! The tree is rebuilt from the registry whenever its generation changes and cached; attribute
//! values that change over time (sizes, link state, connector status, ...) are closures evaluated
//! when a file is opened.  Like /proc it is an overlay on the path space (see `fs::proc_path`),
//! not a mountable file system.  Symlinks have relative targets as in Linux; `walk` resolves a
//! path component by component so `..` after a symlink means the real parent (`device/..`).
//! Writable: `uevent` (root only), which re-emits the uevent for coldplug.
//!
//! Layout: /sys/devices/<tree>, /sys/bus/<bus>/{devices,drivers}, /sys/class/<class>/<name>,
//! /sys/block/<disk>, /sys/dev/{block,char}/MAJ:MIN, plus /sys/kernel, /sys/firmware,
//! /sys/devices/system/cpu.

use super::procfs::Node;
use crate::drivers::devreg::{self, Attr, DeviceInfo};
use crate::errno::*;
use crate::sync::Spinlock;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

pub const SYSFS_MAGIC: u64 = 0x6265_6572;
/// st_dev of every /sys node.
pub const SYSFS_DEV: u64 = 0x73_79_73;

enum E {
    Dir,
    File(Attr),
    Uevent(usize),
    Link(String),
}

struct Tree {
    generation_no: u64,
    cg_gen: u64,
    devs: Arc<Vec<DeviceInfo>>,
    map: BTreeMap<String, E>,
}

static CACHE: Spinlock<Option<Arc<Tree>>> = Spinlock::new(None);

fn add(t: &mut BTreeMap<String, E>, path: &str, e: E) {
    let mut cur = String::new();
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    for (i, p) in parts.iter().enumerate() {
        cur.push('/');
        cur.push_str(p);
        if i + 1 < parts.len() {
            t.entry(cur.clone()).or_insert(E::Dir);
        }
    }
    t.insert(cur, e);
}

fn sfile(t: &mut BTreeMap<String, E>, path: &str, text: &str) {
    add(t, path, E::File(Attr::S(format!("{text}\n"))));
}

fn dfile(t: &mut BTreeMap<String, E>, path: &str, f: impl Fn() -> String + Send + Sync + 'static) {
    add(t, path, E::File(Attr::D(Arc::new(move || format!("{}\n", f()).into_bytes()))));
}

fn build(generation_no: u64, devs: Arc<Vec<DeviceInfo>>) -> Tree {
    let mut t: BTreeMap<String, E> = BTreeMap::new();
    t.insert("/sys".to_string(), E::Dir);
    for d in ["block", "bus", "class", "dev/block", "dev/char", "devices/system", "devices/virtual", "devices/platform", "firmware", "kernel", "module", "fs", "power"] {
        add(&mut t, &format!("/sys/{d}/.k"), E::Dir);
        t.remove(&format!("/sys/{d}/.k"));
        t.entry(format!("/sys/{d}")).or_insert(E::Dir);
    }
    for b in ["pci", "usb", "virtio", "platform", "scsi", "mmc", "serio", "hid", "acpi"] {
        t.insert(format!("/sys/bus/{b}"), E::Dir);
        t.insert(format!("/sys/bus/{b}/devices"), E::Dir);
        t.insert(format!("/sys/bus/{b}/drivers"), E::Dir);
    }
    for c in [
        "block", "net", "input", "drm", "sound", "tty", "video4linux", "bluetooth", "misc", "mem", "dmi", "power_supply", "backlight", "graphics", "rtc", "leds", "thermal", "hwmon", "usbmisc", "hidraw", "vtconsole", "tpm",
    ] {
        t.insert(format!("/sys/class/{c}"), E::Dir);
    }
    for (i, d) in devs.iter().enumerate() {
        if d.subsystem.is_empty() {
            continue;
        }
        let base = format!("/sys{}", d.path);
        let name = d.name().to_string();
        add(&mut t, &format!("{base}/uevent"), E::Uevent(i));
        for (a, v) in &d.attrs {
            add(&mut t, &format!("{base}/{a}"), E::File(v.clone()));
        }
        if d.major != 0 || d.is_block {
            sfile(&mut t, &format!("{base}/dev"), &format!("{}:{}", d.major, d.minor));
            let kind = if d.is_block { "block" } else { "char" };
            add(&mut t, &format!("/sys/dev/{kind}/{}:{}", d.major, d.minor), E::Link(devreg::relative_link(&format!("/sys/dev/{kind}"), &base)));
        }
        let sub_dir = if devreg::is_bus(&d.subsystem) { format!("/sys/bus/{}", d.subsystem) } else { format!("/sys/class/{}", d.subsystem) };
        add(&mut t, &format!("{base}/subsystem"), E::Link(devreg::relative_link(&base, &sub_dir)));
        if devreg::is_bus(&d.subsystem) {
            let ldir = format!("{sub_dir}/devices");
            add(&mut t, &format!("{ldir}/{name}"), E::Link(devreg::relative_link(&ldir, &base)));
            if !d.driver.is_empty() {
                let ddir = format!("{sub_dir}/drivers/{}", d.driver);
                t.entry(ddir.clone()).or_insert(E::Dir);
                add(&mut t, &format!("{ddir}/{name}"), E::Link(devreg::relative_link(&ddir, &base)));
                add(&mut t, &format!("{base}/driver"), E::Link(devreg::relative_link(&base, &ddir)));
            }
        } else {
            add(&mut t, &format!("{sub_dir}/{name}"), E::Link(devreg::relative_link(&sub_dir, &base)));
            if d.subsystem == "block" && d.devtype == "disk" {
                add(&mut t, &format!("/sys/block/{name}"), E::Link(devreg::relative_link("/sys/block", &base)));
            }
        }
        for (ln, target) in &d.links {
            add(&mut t, &format!("{base}/{ln}"), E::Link(devreg::relative_link(&base, &format!("/sys{target}"))));
        }
    }
    // /sys/module/<name>: the built-in drivers in use (no loadable modules; Linux shows built-ins here too).
    for (name, _) in devreg::builtin_modules() {
        t.insert(format!("/sys/module/{name}"), E::Dir);
        t.insert(format!("/sys/module/{name}/parameters"), E::Dir);
    }
    // Kernel-wide files.
    dfile(&mut t, "/sys/kernel/hostname", crate::syscall::hostname);
    sfile(&mut t, "/sys/kernel/osrelease", "7.3.5-pomelo");
    sfile(&mut t, "/sys/kernel/ostype", "Linux");
    sfile(&mut t, "/sys/kernel/uevent_helper", "");
    dfile(&mut t, "/sys/kernel/uevent_seqnum", || devreg::seqnum().to_string());
    let last = crate::arch::smp::online() - 1;
    let range = if last == 0 { String::from("0") } else { format!("0-{last}") };
    for f in ["online", "present", "possible"] {
        sfile(&mut t, &format!("/sys/devices/system/cpu/{f}"), &range);
    }
    sfile(&mut t, "/sys/devices/system/cpu/offline", "");
    sfile(&mut t, "/sys/devices/system/cpu/kernel_max", &last.to_string());
    for (name, text) in crate::arch::spec::vulnerabilities() {
        sfile(&mut t, &format!("/sys/devices/system/cpu/vulnerabilities/{name}"), &text);
    }
    cpu_and_node_dirs(&mut t);
    // Transparent huge pages ("THP-lite": 512 contiguous frames per 2 MiB fault, 4 KiB PTEs; see mm::vm::THP_MODE).
    {
        use core::sync::atomic::Ordering::Relaxed;
        let get: Arc<dyn Fn() -> Vec<u8> + Send + Sync> = Arc::new(|| {
            let m = crate::mm::vm::THP_MODE.load(Relaxed);
            let names = ["never", "madvise", "always"];
            let v: Vec<String> = (0..3).map(|i| if m as usize == i { format!("[{}]", names[i]) } else { names[i].to_string() }).collect();
            // order in Linux: always madvise never
            format!("{} {} {}\n", v[2], v[1], v[0]).into_bytes()
        });
        let set: Arc<dyn Fn(&[u8]) -> Result<(), Errno> + Send + Sync> = Arc::new(|b| {
            let t = core::str::from_utf8(b).map_err(|_| EINVAL)?.trim();
            let m = match t {
                "never" => 0,
                "madvise" => 1,
                "always" => 2,
                _ => return Err(EINVAL),
            };
            crate::mm::vm::THP_MODE.store(m, Relaxed);
            Ok(())
        });
        add(&mut t, "/sys/kernel/mm/transparent_hugepage/enabled", E::File(Attr::W(get, set)));
        sfile(&mut t, "/sys/kernel/mm/transparent_hugepage/hpage_pmd_size", "2097152");
        sfile(&mut t, "/sys/kernel/mm/transparent_hugepage/defrag", "always defer defer+madvise [madvise] never");
        dfile(&mut t, "/sys/kernel/mm/transparent_hugepage/pomelo_batched_faults", || crate::mm::vm::THP_BATCHES.load(Relaxed).to_string());
        dfile(&mut t, "/sys/kernel/mm/transparent_hugepage/pomelo_fallbacks", || crate::mm::vm::THP_FALLBACKS.load(Relaxed).to_string());
    }
    for f in crate::pm::sysfs_files(crate::arch::cpuinfo::machine().n()) {
        match f {
            crate::pm::PmFile::Ro(path, g) => dfile(&mut t, &path, move || g()),
            crate::pm::PmFile::Rw(path, g, s) => {
                let g: Arc<dyn Fn() -> String + Send + Sync> = Arc::from(g);
                let s: Arc<dyn Fn(&[u8]) -> Result<(), Errno> + Send + Sync> = Arc::from(s);
                add(&mut t, &path, E::File(Attr::W(Arc::new(move || format!("{}\n", g()).into_bytes()), s)));
            }
        }
    }
    for (name, data) in crate::acpi::table_files() {
        let data = data.clone();
        add(&mut t, &format!("/sys/firmware/acpi/tables/{name}"), E::File(Attr::D(Arc::new(move || data.to_vec()))));
    }
    if crate::arch::uefi::describe().starts_with("boot: UEFI") {
        sfile(&mut t, "/sys/firmware/efi/fw_platform_size", "64");
    }
    cgroup_files(&mut t);
    Tree { generation_no, cg_gen: crate::task::cgroup::generation(), devs, map: t }
}

/// Where the control group tree (task/cgroup.rs) appears.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The files of every control group under /sys/fs/cgroup.  `cgroup.procs` moves a process, `cpu.max` sets the limit.
fn cgroup_files(t: &mut BTreeMap<String, E>) {
    use crate::task::cgroup::{self, Cg};
    t.insert(CGROUP_ROOT.to_string(), E::Dir);
    let mut stack = alloc::vec![cgroup::root()];
    while let Some(cg) = stack.pop() {
        stack.extend(cg.children());
        let base = if cg.rel.is_empty() { CGROUP_ROOT.to_string() } else { format!("{CGROUP_ROOT}/{}", cg.rel) };
        t.insert(base.clone(), E::Dir);
        sfile(t, &format!("{base}/cgroup.controllers"), "cpu");
        let c = cg.clone();
        let get: Arc<dyn Fn() -> Vec<u8> + Send + Sync> = Arc::new(move || {
            let mut s = String::new();
            for pid in crate::task::cgroup_pids(&c) {
                s += &format!("{pid}\n");
            }
            s.into_bytes()
        });
        let target = cg.clone();
        let set: Arc<dyn Fn(&[u8]) -> Result<(), Errno> + Send + Sync> = Arc::new(move |b| {
            let pid: u32 = core::str::from_utf8(b).map_err(|_| EINVAL)?.trim().parse().map_err(|_| EINVAL)?;
            crate::task::cgroup_attach(pid, target.clone())
        });
        add(t, &format!("{base}/cgroup.procs"), E::File(Attr::W(get, set)));
        // The controller is always on; writing the file is accepted for the tools that do (+cpu / -cpu).
        let set: Arc<dyn Fn(&[u8]) -> Result<(), Errno> + Send + Sync> = Arc::new(|b| {
            let ok = core::str::from_utf8(b).is_ok_and(|s| s.split_whitespace().all(|w| w == "+cpu" || w == "-cpu"));
            if ok { Ok(()) } else { Err(EINVAL) }
        });
        add(t, &format!("{base}/cgroup.subtree_control"), E::File(Attr::W(Arc::new(|| b"cpu\n".to_vec()), set)));
        if !cg.is_root() {
            let (g, s2) = (cg.clone(), cg.clone());
            let set: Arc<dyn Fn(&[u8]) -> Result<(), Errno> + Send + Sync> = Arc::new(move |b| s2.set_max(core::str::from_utf8(b).map_err(|_| EINVAL)?));
            add(t, &format!("{base}/cpu.max"), E::File(Attr::W(Arc::new(move || g.max_text().into_bytes()), set)));
            let g = cg.clone();
            add(t, &format!("{base}/cpu.stat"), E::File(Attr::D(Arc::new(move || Cg::stat_text(&g).into_bytes()))));
        }
    }
}

/// A path inside the control group tree, as the group's path below the root ("" = the root).
pub fn cgroup_rel(abs: &str) -> Option<&str> {
    abs.strip_prefix(CGROUP_ROOT).filter(|r| r.is_empty() || r.starts_with('/')).map(|r| r.trim_matches('/'))
}

/// /sys/devices/system/cpu/cpuN/{topology,cache,nodeM} and /sys/devices/system/node (see arch::cpuinfo, arch::numa).
/// No cpufreq: nothing scales frequency, so the directory is not made up.
fn cpu_and_node_dirs(t: &mut BTreeMap<String, E>) {
    use crate::arch::cpuinfo::{cpulist, cpumap};
    let m = crate::arch::cpuinfo::machine();
    let nm = crate::arch::cpuinfo::numa();
    let n = m.n();
    let nbits = crate::arch::smp::present().max(n);
    let cpu = "/sys/devices/system/cpu";
    for c in 0..n {
        let tp = &m.topo[c];
        let base = format!("{cpu}/cpu{c}/topology");
        sfile(t, &format!("{base}/physical_package_id"), &tp.package.to_string());
        sfile(t, &format!("{base}/die_id"), &tp.die.to_string());
        sfile(t, &format!("{base}/core_id"), &tp.core.to_string());
        let sets = [
            ("thread_siblings", m.thread_mask(c)),
            ("core_cpus", m.thread_mask(c)),
            ("core_siblings", m.package_mask(c)),
            ("package_cpus", m.package_mask(c)),
            ("die_cpus", m.die_mask(c)),
        ];
        for (name, mask) in sets {
            sfile(t, &format!("{base}/{name}"), &cpumap(mask, nbits));
            sfile(t, &format!("{base}/{name}_list"), &cpulist(mask));
        }
        for (i, k) in m.caches.iter().enumerate() {
            let d = format!("{cpu}/cpu{c}/cache/index{i}");
            let mask = m.cache_mask(c, k);
            sfile(t, &format!("{d}/level"), &k.level.to_string());
            sfile(t, &format!("{d}/type"), k.kind_name());
            sfile(t, &format!("{d}/size"), &format!("{}K", k.size / 1024));
            sfile(t, &format!("{d}/coherency_line_size"), &k.line.to_string());
            sfile(t, &format!("{d}/number_of_sets"), &k.sets.to_string());
            sfile(t, &format!("{d}/ways_of_associativity"), &k.ways.to_string());
            sfile(t, &format!("{d}/physical_line_partition"), "1");
            sfile(t, &format!("{d}/shared_cpu_map"), &cpumap(mask, nbits));
            sfile(t, &format!("{d}/shared_cpu_list"), &cpulist(mask));
        }
        let node = nm.node_of_cpu(c);
        add(t, &format!("{cpu}/cpu{c}/node{node}"), E::Link(format!("../../node/node{node}")));
    }
    let node = "/sys/devices/system/node";
    let cnt = nm.nodes.len();
    let all = if cnt >= 64 { u64::MAX } else { (1u64 << cnt) - 1 };
    sfile(t, &format!("{node}/online"), &cpulist(all));
    sfile(t, &format!("{node}/possible"), &cpulist(all));
    sfile(t, &format!("{node}/has_cpu"), &cpulist(nm.mask_with_cpus()));
    sfile(t, &format!("{node}/has_memory"), &cpulist(nm.mask_with_mem()));
    sfile(t, &format!("{node}/has_normal_memory"), &cpulist(nm.mask_with_mem()));
    for (i, nd) in nm.nodes.iter().enumerate() {
        let d = format!("{node}/node{i}");
        add(t, &format!("{d}/.k"), E::Dir);
        sfile(t, &format!("{d}/cpulist"), &cpulist(nd.cpus));
        sfile(t, &format!("{d}/cpumap"), &cpumap(nd.cpus, nbits));
        let row: Vec<String> = nm.dist[i].iter().map(|x| x.to_string()).collect();
        sfile(t, &format!("{d}/distance"), &row.join(" "));
        // Free pages are not tracked per node (the frame allocator has no node awareness): MemFree is only
        // honest when there is one node, where it is the machine-wide number.
        let mut text = format!("Node {i} MemTotal:       {:>8} kB\n", nd.mem_kb);
        if cnt == 1 {
            let (free, total) = crate::mm::phys::stats();
            text += &format!("Node {i} MemFree:        {:>8} kB\nNode {i} MemUsed:        {:>8} kB\n", free * 4, (total - free) * 4);
        }
        add(t, &format!("{d}/meminfo"), E::File(Attr::D(Arc::new(move || {
            if cnt == 1 {
                let (free, total) = crate::mm::phys::stats();
                format!("Node 0 MemTotal:       {:>8} kB\nNode 0 MemFree:        {:>8} kB\nNode 0 MemUsed:        {:>8} kB\n", total * 4, free * 4, (total - free) * 4).into_bytes()
            } else {
                text.clone().into_bytes()
            }
        }))));
        for c in 0..n {
            if nd.cpus >> c & 1 != 0 {
                add(t, &format!("{d}/cpu{c}"), E::Link(format!("../../cpu/cpu{c}")));
            }
        }
    }
}

pub fn shutdown() {
    crate::arch::cpuinfo::shutdown();
    *CACHE.lock() = None;
}

fn tree() -> Arc<Tree> {
    devreg::refresh(false);
    let devs = devreg::snapshot();
    let generation_no = devreg::generation();
    let mut c = CACHE.lock();
    let cg_gen = crate::task::cgroup::generation();
    if let Some(t) = c.as_ref().filter(|t| t.generation_no == generation_no && t.cg_gen == cg_gen) {
        return t.clone();
    }
    drop(c);
    let t = Arc::new(build(generation_no, devs));
    if !devreg::is_down() {
        *CACHE.lock() = Some(t.clone());
    }
    t
}

fn kind_type(e: &E) -> u8 {
    match e {
        E::Dir => 4,
        E::Link(_) => 10,
        _ => 8,
    }
}

/// Look up an existing node of the tree at its canonical path (no links followed in the middle).
pub fn lookup(path: &str) -> Result<Node, Errno> {
    let trailing = path.len() > 1 && path.ends_with('/');
    let path = if path.len() > 1 { path.trim_end_matches('/') } else { path };
    let t = tree();
    if trailing && !matches!(t.map.get(path), Some(E::Dir) | None) {
        return Err(ENOTDIR);
    }
    match t.map.get(path) {
        Some(E::File(a)) => Ok(Node::File(a.bytes())),
        Some(E::Uevent(i)) => Ok(Node::File(t.devs[*i].uevent_text().into_bytes())),
        Some(E::Link(l)) => Ok(Node::Link(l.clone())),
        Some(E::Dir) => {
            let prefix = format!("{path}/");
            let mut kids: Vec<(String, u8)> = Vec::new();
            for (k, e) in t.map.range(prefix.clone()..) {
                let Some(rest) = k.strip_prefix(&prefix) else { break };
                if rest.contains('/') {
                    continue;
                }
                kids.push((rest.to_string(), kind_type(e)));
            }
            Ok(Node::Dir(kids))
        }
        None => Err(ENOENT),
    }
}

/// (st_mode, st_size, st_ino) without evaluating attribute closures.
pub fn stat(path: &str) -> Result<(u32, u64, u64), Errno> {
    let trailing = path.len() > 1 && path.ends_with('/');
    let path = if path.len() > 1 { path.trim_end_matches('/') } else { path };
    let t = tree();
    let e = t.map.get(path).ok_or(ENOENT)?;
    if trailing && !matches!(e, E::Dir) {
        return Err(ENOTDIR);
    }
    let mode = match e {
        E::Dir => 0o040555,
        E::Link(_) => 0o120777,
        E::Uevent(_) => 0o100644,
        E::File(_) if path.starts_with("/sys/firmware/acpi/tables/") => 0o100400,
        E::File(a) => {
            // Attributes are 0444, except the binary PCI config space (0644 in Linux).
            if matches!(a, Attr::W(..)) { 0o100644 } else { 0o100444 }
        }
    };
    let size = match e {
        E::Link(l) => l.len() as u64,
        E::Dir => 0,
        _ => 4096,
    };
    Ok((mode, size, ino_of(path)))
}

/// Stable inode number: a hash of the canonical path.
pub fn ino_of(path: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h & 0x0fff_ffff_ffff) | 0x1000
}

/// Target of the symlink at `path` (the raw, relative text), if it is one.
pub fn readlink(path: &str) -> Option<String> {
    match tree().map.get(path) {
        Some(E::Link(l)) => Some(l.clone()),
        _ => None,
    }
}

/// Physical resolution of `path` relative to `base`: every component but the last is looked up
/// and symlinks among them are expanded, `..` goes to the real parent.  The last component is
/// returned as is (so lstat/readlink see the link); a trailing `/`, `.` or `..` resolves it too.
/// `None` when the walk leaves /sys (the caller then uses its normal path handling).
pub fn walk(base: &str, path: &str) -> Option<String> {
    let t = tree();
    let mut cur: Vec<String> = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    let push_front = |pending: &mut Vec<String>, p: &str| {
        for c in p.split('/').rev().filter(|c| !c.is_empty()) {
            pending.push(c.to_string());
        }
    };
    let trailing = path.ends_with('/') || path.ends_with("/.") || path == ".";
    if !path.starts_with('/') {
        for c in base.split('/').filter(|c| !c.is_empty()) {
            cur.push(c.to_string());
        }
    }
    push_front(&mut pending, path);
    if trailing {
        pending.insert(0, ".".to_string()); // consumed last: forces the final component to resolve
    }
    let mut budget = 40u32;
    while let Some(c) = pending.pop() {
        match c.as_str() {
            "." => continue,
            ".." => {
                cur.pop();
                continue;
            }
            _ => {}
        }
        let is_last = pending.is_empty();
        let mut cand = String::new();
        for p in &cur {
            cand.push('/');
            cand.push_str(p);
        }
        cand.push('/');
        cand.push_str(&c);
        let in_sys = cand == "/sys" || cand.starts_with("/sys/");
        if in_sys && (!is_last || trailing) {
            if let Some(E::Link(target)) = t.map.get(&cand) {
                budget = budget.checked_sub(1)?;
                if target.starts_with('/') {
                    cur.clear();
                }
                push_front(&mut pending, target);
                continue;
            }
        }
        cur.push(c);
    }
    let mut out = String::new();
    for p in &cur {
        out.push('/');
        out.push_str(p);
    }
    if !(out == "/sys" || out.starts_with("/sys/")) {
        return None;
    }
    if trailing {
        out.push('/'); // "file/" is ENOTDIR, a link with a slash was resolved above
    }
    Some(out)
}

/// Resolve the target of the final symlink at `abs` for `follow`: the joined (not normalised) path.
pub fn follow(abs: &str) -> Option<String> {
    let target = readlink(abs)?;
    if target.starts_with('/') {
        return Some(target);
    }
    let parent = abs.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    Some(format!("{parent}/{target}"))
}

/// An opened `uevent` file: reads give the variables, writing "add"/"change"/... re-emits the event.
pub struct UeventFile {
    text: Vec<u8>,
    pos: Spinlock<usize>,
    devpath: String,
    can_write: bool,
}

pub fn open_uevent(abs: &str, write: bool) -> Result<Arc<dyn super::FileObject>, Errno> {
    let t = tree();
    let Some(E::Uevent(i)) = t.map.get(abs) else { return Err(if write { EACCES } else { ENOENT }) };
    if write && crate::task::current().cred.lock().euid != 0 {
        return Err(EACCES);
    }
    let d = &t.devs[*i];
    Ok(Arc::new(UeventFile { text: d.uevent_text().into_bytes(), pos: Spinlock::new(0), devpath: d.path.clone(), can_write: write }))
}

/// Is `abs` a writable attribute?
pub fn is_writable_attr(abs: &str) -> bool {
    matches!(tree().map.get(abs), Some(E::File(Attr::W(..))))
}

/// An opened writable attribute: reads give its text, a write calls its setter (root only).
pub struct AttrFile {
    text: Vec<u8>,
    pos: Spinlock<usize>,
    set: Arc<dyn Fn(&[u8]) -> Result<(), Errno> + Send + Sync>,
}

pub fn open_attr(abs: &str) -> Result<Arc<dyn super::FileObject>, Errno> {
    let t = tree();
    let Some(E::File(Attr::W(get, set))) = t.map.get(abs) else { return Err(EACCES) };
    if crate::task::current().cred.lock().euid != 0 {
        return Err(EACCES);
    }
    Ok(Arc::new(AttrFile { text: get(), pos: Spinlock::new(0), set: set.clone() }))
}

impl super::FileObject for AttrFile {
    fn read(&self, out: &mut [u8], _nonblock: bool) -> Result<usize, Errno> {
        let mut pos = self.pos.lock();
        let n = out.len().min(self.text.len().saturating_sub(*pos));
        out[..n].copy_from_slice(&self.text[*pos..*pos + n]);
        *pos += n;
        Ok(n)
    }
    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        (self.set)(buf)?;
        Ok(buf.len())
    }
    fn poll(&self) -> u32 {
        super::POLLIN | super::POLLOUT
    }
    fn mode(&self) -> u32 {
        super::ramfs::S_IFREG | 0o644
    }
    fn label(&self) -> &'static str {
        "/sys"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Is `abs` the uevent file of a device?
pub fn is_uevent(abs: &str) -> bool {
    abs.ends_with("/uevent") && matches!(tree().map.get(abs), Some(E::Uevent(_)))
}

impl super::FileObject for UeventFile {
    fn read(&self, out: &mut [u8], _nonblock: bool) -> Result<usize, Errno> {
        let mut pos = self.pos.lock();
        let n = out.len().min(self.text.len().saturating_sub(*pos));
        out[..n].copy_from_slice(&self.text[*pos..*pos + n]);
        *pos += n;
        Ok(n)
    }
    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        if !self.can_write {
            return Err(EBADF);
        }
        // "add", "change", "remove", "bind", "unbind", "move", "online", "offline", optionally
        // followed by " <uuid>" and a newline.  Anything else is EINVAL, as in Linux.
        let text = core::str::from_utf8(&buf[..buf.len().min(64)]).map_err(|_| EINVAL)?;
        let action = text.split_ascii_whitespace().next().ok_or(EINVAL)?;
        if !matches!(action, "add" | "change" | "remove" | "bind" | "unbind" | "move" | "online" | "offline") {
            return Err(EINVAL);
        }
        devreg::trigger(&self.devpath, action);
        Ok(buf.len())
    }
    fn poll(&self) -> u32 {
        super::POLLIN | super::POLLOUT
    }
    fn mode(&self) -> u32 {
        super::ramfs::S_IFREG | 0o644
    }
    fn label(&self) -> &'static str {
        "/proc"
    }
    fn seek(&self, offset: i64, whence: u64) -> Result<u64, Errno> {
        let mut pos = self.pos.lock();
        let base = match whence {
            0 => 0,
            1 => *pos as i64,
            2 => self.text.len() as i64,
            _ => return Err(EINVAL),
        };
        let new = base.checked_add(offset).filter(|&n| n >= 0).ok_or(EINVAL)?;
        *pos = new as usize;
        Ok(new as u64)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// An `O_PATH|O_NOFOLLOW` handle on a symlink (what systemd's chase() opens).
pub struct LinkFd {
    pub target: String,
}

impl super::FileObject for LinkFd {
    fn poll(&self) -> u32 {
        0
    }
    fn mode(&self) -> u32 {
        super::ramfs::S_IFLNK | 0o777
    }
    fn label(&self) -> &'static str {
        "/proc"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
