// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! /proc (minimal): self, <pid>/{maps,status,stat,cmdline,comm,exe,cwd,fd}, cpuinfo, meminfo, stat, uptime,
//! version, loadavg, mounts.  Files are generated when read.

use super::*;
use crate::sched;
use crate::task::{self, Process};
use alloc::format;

/// The directory `name` of `parent` (made if the initramfs does not have it).
fn ensure_dir(parent: &Arc<Inode>, name: &str) -> Arc<Inode> {
    match parent.child(name) {
        Ok(Some(d)) if d.is_dir() => d,
        _ => {
            let d = Inode::new_dir(0o555);
            let _ = parent.add_child(name, d.clone());
            d
        }
    }
}

pub fn mount_proc(root: &Arc<Inode>) {
    let d = ensure_dir(root, "proc");
    let p = Inode::new(Kind::DynDir(Box::new(ProcRoot)), S_IFDIR | 0o555, 2);
    let _ = mount_on(&d, p, "proc /proc proc rw 0 0");
}

struct ProcRoot;

fn genf(f: impl Fn() -> String + Send + Sync + 'static) -> Arc<Inode> {
    Inode::new_gen(0o444, move || f().into_bytes())
}

impl DynDir for ProcRoot {
    fn lookup(&self, name: &str) -> Option<Arc<Inode>> {
        Some(match name {
            "self" | "thread-self" => Inode::new_symlink(&format!("{}", sched::cur().proc.pid)),
            "cpuinfo" => genf(cpuinfo),
            "idregs" => genf(idregs),
"meminfo" => genf(meminfo),
            "heapstat" => genf(crate::hardening::heapstat),
            "hardening" => crate::hardening::proc_node(),
            "kstack_test" if crate::mm::kstack::test_hook() => crate::mm::kstack::proc_node(),
            "stat" => genf(stat),
            "uptime" => genf(|| {
                let t = sched::now_ns() / 10_000_000;
                format!("{}.{:02} {}.{:02}\n", t / 100, t % 100, t / 100, t % 100)
            }),
            "version" => genf(|| String::from("Linux version 6.1.0-pomelo (pomelo@arm64) (rustc) #1 SMP PREEMPT\n")),
            "loadavg" => genf(|| format!("0.00 0.00 0.00 {}/{} {}\n", sched::run_queue_len() + 1, task::process_count(), 1)),
            "mounts" => genf(|| {
                let mut s = String::from("rootfs / rootfs rw 0 0\n");
                for m in mount_list() {
                    s.push_str(&m);
                    s.push('\n');
                }
                s
            }),
            "filesystems" => genf(|| String::from("nodev\tproc\next2\n")),
            "cmdline" => genf(|| { let mut s = crate::platform::CMDLINE.lock().clone(); s.push('\n'); s }),
            "bluetooth" => Inode::new_gen(0o400, || crate::bluetooth::proc_text().into_bytes()),
            "sd" => Inode::new_gen(0o400, || crate::drivers::sdhci::proc_sd().into_bytes()),
            "emmc" => Inode::new_ctl(0o600, || crate::drivers::emmc::proc_read().into_bytes(), crate::drivers::emmc::proc_write),
            "kmsg" => Inode::new_gen(0o400, || crate::console::kmsg(usize::MAX)),
            "gps" if crate::drivers::gps::present() => Inode::new_gen(0o400, || crate::drivers::gps::proc_text().into_bytes()),
            "ir_inject" if crate::drivers::ir::present() => crate::drivers::ir::proc_inode(),
            "i2c" => Inode::new_gen(0o444, || crate::i2c::proc_text().into_bytes()),
            "touch" => Inode::new_gen(0o400, || crate::touch::proc_text().into_bytes()),
            "touch_inject" if crate::touch::mock_active() => crate::touch::inject_inode(),
            "audit" => Inode::new_gen(0o400, || crate::audit::dump().into_bytes()),
            "sys" => Inode::new_dir(0o555),
            "net" => Inode::new(Kind::DynDir(Box::new(NetDir)), S_IFDIR | 0o555, 2),
            n => {
                let pid: u32 = n.parse().ok()?;
                task::find_proc(pid)?;
                Inode::new(Kind::DynDir(Box::new(PidDir { pid })), S_IFDIR | 0o555, 2)
            }
        })
    }

    fn list(&self) -> Vec<(String, u32)> {
        let mut v: Vec<(String, u32)> = ["self", "cpuinfo", "idregs", "meminfo", "heapstat", "stat", "uptime", "version", "loadavg", "mounts", "filesystems", "cmdline", "kmsg", "audit", "hardening", "bluetooth", "i2c", "touch", "sd", "emmc", "sys", "net"]
            .iter()
            .map(|n| (String::from(*n), 0))
            .collect();
        if crate::drivers::gps::present() {
            v.push((String::from("gps"), 0));
        }
        if crate::drivers::ir::present() {
            v.push((String::from("ir_inject"), 0));
        }
        for p in task::all_pids() {
            v.push((format!("{p}"), 0));
        }
        v
    }
}

struct PidDir {
    pid: u32,
}

/// Process state letter: R when any thread is runnable, Z for a zombie, else S (sleeping).
fn state_char(p: &Arc<Process>) -> char {
    if p.zombie.load(Ordering::Relaxed) {
        'Z'
    } else if p.stop_sig.load(Ordering::Relaxed) != 0 {
        'T'
    } else if p.threads.lock().iter().any(|t| t.state.load(Ordering::Relaxed) == task::ST_RUN) {
        'R'
    } else {
        'S'
    }
}

/// (utime, stime) of all threads in clock ticks (USER_HZ = 100).
fn cpu_ticks(p: &Arc<Process>) -> (u64, u64) {
    let t = p.threads.lock();
    (t.iter().map(|t| t.utime_ns.load(Ordering::Relaxed)).sum::<u64>() / 10_000_000, t.iter().map(|t| t.stime_ns.load(Ordering::Relaxed)).sum::<u64>() / 10_000_000)
}

fn status(p: &Arc<Process>) -> String {
    let rss = p.mm().resident_pages() * 4;
    let vsz = p.mm().vm_info().0 / 1024;
    let st = state_char(p);
    let long = match st { 'R' => "running", 'Z' => "zombie", 'T' => "stopped", _ => "sleeping" };
    format!(
        "Name:\t{}\nState:\t{} ({})\nTgid:\t{}\nPid:\t{}\nPPid:\t{}\nUid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nVmSize:\t{} kB\nVmRSS:\t{} kB\nThreads:\t{}\nSigPnd:\t{:016x}\n",
        p.comm.lock().clone(),
        st,
        long,
        p.pid,
        p.pid,
        p.ppid.load(Ordering::Relaxed),
        p.uid.load(Ordering::Relaxed),
        p.euid.load(Ordering::Relaxed),
        p.suid.load(Ordering::Relaxed),
        p.euid.load(Ordering::Relaxed),
        p.gid.load(Ordering::Relaxed),
        p.egid.load(Ordering::Relaxed),
        p.sgid.load(Ordering::Relaxed),
        p.egid.load(Ordering::Relaxed),
        vsz,
        rss,
        p.threads.lock().len(),
        p.sig_pending.load(Ordering::Relaxed)
    )
}

/// /proc/PID/stat with the full Linux field set (52 fields, proc(5) order), so stock procps/busybox parsers work.
fn pid_stat(p: &Arc<Process>) -> String {
    let (vsize, brk_start, _brk, stack_top) = p.mm().vm_info();
    let (ut, st) = cpu_ticks(p);
    let zombie = p.zombie.load(Ordering::Relaxed);
    let comm = p.comm.lock().clone();
    let (as_, ae) = { let c = p.cmdline.lock(); (0u64, c.len() as u64) };
    let visible = crate::hardening::may_access(p); // the address fields (start_brk, start_stack) only for the owner and root
    let (brk_start, stack_top) = if visible { (brk_start, stack_top) } else { (0, 0) };
    let cpu = sched::try_cur().map(|_| crate::cpu::cpu_id()).unwrap_or(0);
    let (vsize, rss) = if zombie { (0, 0) } else { (vsize, p.mm().resident_pages()) };
    format!(
        "{pid} ({comm}) {state} {ppid} {pgrp} {sid} 0 -1 4194304 0 0 0 0 {ut} {st} 0 0 20 0 {nthr} 0 {start} {vsize} {rss} 18446744073709551615 \
         0 0 {sp} 0 0 {sigp} 0 0 0 0 0 0 {exsig} {cpu} 0 0 0 0 0 0 0 {brk_start} {as_} {ae} {as_} {ae} {ecode}\n",
        pid = p.pid,
        state = state_char(p),
        ppid = p.ppid.load(Ordering::Relaxed),
        pgrp = p.pgid.load(Ordering::Relaxed),
        sid = p.sid.load(Ordering::Relaxed),
        nthr = p.threads.lock().len().max(1),
        start = p.start_ns / 10_000_000,
        sp = if zombie { 0 } else { stack_top },
        sigp = p.sig_pending.load(Ordering::Relaxed),
        exsig = p.exit_signal,
        ecode = if zombie { p.exit_status.load(Ordering::Relaxed) } else { 0 },
    )
}

impl DynDir for PidDir {
    fn lookup(&self, name: &str) -> Option<Arc<Inode>> {
        let p = task::find_proc(self.pid)?;
        // other users' processes: only status / stat / comm are visible (ps); the rest needs the same ids or CAP_SYS_PTRACE
        if !matches!(name, "status" | "stat" | "comm") && !crate::cred::may_inspect(&p) {
            return None;
        }
        let p0 = p.clone();
        Some(match name {
            // maps, threads (user addresses of another user's process: an ASLR leak) and fd (paths) are for the owner and root
            "maps" => crate::hardening::restrict_to_owner(genf({ let q = p.clone(); move || q.mm().maps() }), &p),
            "status" => genf(move || status(&p)),
            "comm" => genf(move || format!("{}\n", p.comm.lock().clone())),
            "cmdline" => Inode::new_gen(0o444, move || p.cmdline.lock().clone()),
            "stat" => genf(move || pid_stat(&p)),
            // every thread: tid, state (0 run), in_syscall, the syscall number it is in (or last made), user/system ms: where a hung program waits
            "threads" => crate::hardening::restrict_to_owner(genf({ let p = p.clone(); move || {
                let mut s = String::new();
                for t in p.threads.lock().iter() {
                    s.push_str(&format!("tid {} state {} in_syscall {} nr {} pc {:#x} utime_ms {} stime_ms {}\n", t.tid, t.state.load(Ordering::Relaxed), t.in_syscall.load(Ordering::Relaxed) as u8,
                        t.cur_nr.load(Ordering::Relaxed), t.last_pc.load(Ordering::Relaxed), t.utime_ns.load(Ordering::Relaxed) / 1_000_000, t.stime_ns.load(Ordering::Relaxed) / 1_000_000));
                    // user call chain by frame pointers (Ubuntu builds keep them): lr, then the return addresses up the stack
                    s.push_str(&format!("  lr {:#x}", t.last_lr.load(Ordering::Relaxed)));
                    let mut fp = t.last_fp.load(Ordering::Relaxed);
                    for _ in 0..14 {
                        let mut b = [0u8; 16];
                        if fp == 0 || fp & 7 != 0 || p.mm().read(fp, &mut b).is_err() { break; }
                        s.push_str(&format!(" {:#x}", u64::from_le_bytes(b[8..16].try_into().unwrap())));
                        let nfp = u64::from_le_bytes(b[0..8].try_into().unwrap());
                        if nfp <= fp { break; }
                        fp = nfp;
                    }
                    s.push('\n');
                }
                s
            } }), &p0),
            "cwd" => Inode::new_symlink(&p.with_fs(|g| g.cwd.clone())),
            "exe" => Inode::new_symlink(&{ let e = p.exe.lock().clone(); if e.is_empty() { String::from_utf8_lossy(p.cmdline.lock().split(|&c| c == 0).next().unwrap_or(b"")).into_owned() } else { e } }),
            "oom_score_adj" | "oom_adj" | "oom_score" => {
                // accepted and ignored (there is no OOM killer): a scratch file the caller may write
                let i = Inode::new_file(0o644);
                let _ = i.write_at(0, b"0\n");
                i
            }
            "fd" => crate::hardening::restrict_to_owner(Inode::new(Kind::DynDir(Box::new(FdDir { pid: self.pid })), S_IFDIR | 0o555, 2), &p),
            _ => return None,
        })
    }

    fn list(&self) -> Vec<(String, u32)> {
        ["maps", "status", "comm", "cmdline", "stat", "threads", "cwd", "exe", "fd", "oom_score_adj"].iter().map(|n| (String::from(*n), 0)).collect()
    }
}

struct NetDir;

impl DynDir for NetDir {
    fn lookup(&self, name: &str) -> Option<Arc<Inode>> {
        Some(match name {
            "dev" => genf(crate::inet::proc_dev),
            "route" => genf(crate::inet::proc_route),
            "arp" => genf(crate::inet::proc_arp),
            "resolv.conf" => genf(crate::inet::proc_resolv),
            "nic_info" => genf(crate::inet::nic_info),
            "netstat" => Inode::new_gen(0o400, || crate::netdef::render().into_bytes()),
            "netctl" => Inode::new_ctl(0o644, || crate::inet::netctl_status().into_bytes(), |b| crate::inet::netctl_command(core::str::from_utf8(b).map_err(|_| crate::errno::EINVAL)?.trim())),
            "wifi" => Inode::new_ctl_secret(0o600, || crate::drivers::wlan::proc_read().into_bytes(), |b| crate::drivers::wlan::proc_write(core::str::from_utf8(b).map_err(|_| crate::errno::EINVAL)?.trim())),
            "pfilter" => Inode::new_ctl(0o644, || crate::pfilter::dump().into_bytes(), |b| crate::pfilter::load(core::str::from_utf8(b).map_err(|_| crate::errno::EINVAL)?)),
            "tcp" => genf(|| {
                let mut s = String::from("  sl  local_address rem_address   st tx_queue rx_queue\n");
                for (n, (lip, lp, rip, rp, st, tx, rx)) in crate::tcp::table().into_iter().enumerate() {
                    s.push_str(&format!("{:4}: {:08X}:{:04X} {:08X}:{:04X} {:02X} {:08X}:{:08X}\n", n, lip.swap_bytes(), lp, rip.swap_bytes(), rp, st, tx, rx));
                }
                s
            }),
            _ => return None,
        })
    }
    fn list(&self) -> Vec<(String, u32)> {
        ["dev", "route", "arp", "tcp", "resolv.conf", "nic_info", "netctl", "pfilter", "netstat", "wifi"].iter().map(|n| (String::from(*n), 0)).collect()
    }
}

struct FdDir {
    pid: u32,
}

impl DynDir for FdDir {
    fn lookup(&self, name: &str) -> Option<Arc<Inode>> {
        let p = task::find_proc(self.pid)?;
        let fd: i64 = name.parse().ok()?;
        let f = p.files().get(fd).ok()?;
        Some(Inode::new_symlink(&f.path))
    }
    fn list(&self) -> Vec<(String, u32)> {
        task::find_proc(self.pid).map(|p| p.files().open_fds().into_iter().map(|n| (format!("{n}"), 0)).collect()).unwrap_or_default()
    }
}

/// The CPU's ID registers (what the hypervisor reports), the AT_HWCAP words and what else the hardware has.
fn idregs() -> String {
    let mut s = String::new();
    for (i, n) in crate::cpu::IDREG_NAMES.iter().enumerate() {
        let v = crate::cpu::IDREGS[i].load(core::sync::atomic::Ordering::Relaxed);
        if v == u64::MAX {
            s.push_str(&format!("{n}: unreadable (undefined on this CPU)\n"));
        } else {
            s.push_str(&format!("{n}: {v:#018x}\n"));
        }
    }
    s.push_str(&format!("MIDR_EL1: {:#018x}\nMPIDR_EL1: {:#018x}\n", crate::cpu::midr(), crate::cpu::mpidr()));
    let m = crate::cpu::midr();
    s.push_str(&format!("core: {} {}\n", crate::cpu::part_name(m).unwrap_or("unknown"), crate::cpu::rev_string(m)));
    let (h, h2) = crate::cpu::hwcap();
    s.push_str(&format!("AT_HWCAP: {h:#x}\nAT_HWCAP2: {h2:#x}\n"));
    s.push_str(&format!("hardware features not supported by this kernel: {}\n", crate::cpu::hardware_features().join(" ")));
    s
}

fn cpuinfo() -> String {
    let (hw, hw2) = crate::cpu::hwcap();
    let mut feats: Vec<&str> = (0..32).filter(|b| hw >> b & 1 != 0).map(|b| crate::cpu::HWCAP_NAMES[b]).collect();
    feats.extend((0..24).filter(|b| hw2 >> b & 1 != 0).map(|b| crate::cpu::HWCAP2_NAMES[b]));
    let mut s = String::new();
    for i in 0..crate::smp::online().max(1) {
        let midr = crate::cpu::cpu_midr(i);
        let model = match crate::cpu::part_name(midr) {
            Some(n) => format!("model name\t: {n} {}\n", crate::cpu::rev_string(midr)),
            None => String::new(),
        };
        s.push_str(&format!(
            "processor\t: {}\nBogoMIPS\t: {}.00\nFeatures\t: {}\nCPU implementer\t: {:#04x}\nCPU architecture: 8\nCPU variant\t: {:#x}\nCPU part\t: {:#05x}\nCPU revision\t: {}\n{}\n",
            i,
            crate::timer::frequency() / 500_000,
            feats.join(" "),
            midr >> 24 & 0xff,
            midr >> 20 & 0xf,
            midr >> 4 & 0xfff,
            midr & 0xf,
            model
        ));
    }
    s
}

/// "0-3,6" style CPU list and the hexadecimal mask of a CPU bit set.
fn cpu_list(mask: u64) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < 64 {
        if mask >> i & 1 != 0 {
            let mut j = i;
            while j + 1 < 64 && mask >> (j + 1) & 1 != 0 {
                j += 1;
            }
            if !out.is_empty() {
                out.push(',');
            }
            if j == i { out.push_str(&format!("{i}")); } else { out.push_str(&format!("{i}-{j}")); }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    out.push('\n');
    out
}

/// /sys/devices/system/cpu/cpuN/{topology,cache}: what lscpu, hwloc and glibc's cache queries read.  The values come from MPIDR_EL1
/// (cluster = Aff1, or Aff2 with the MT bit) and CLIDR / CCSIDR of the boot CPU (the kernel assumes identical cores).
fn mount_cpu_topology(cpu_dir: &Arc<Inode>) {
    let n = crate::smp::online().max(1).min(crate::cpu::CPU_MIDR.len());
    let topo: Vec<crate::cpu::Topo> = (0..n).map(|i| crate::cpu::topo_of(crate::smp::MPIDR[i].load(Ordering::Relaxed))).collect();
    let mut caches = Vec::new();
    crate::cpu::for_each_cache(|c| caches.push(c));
    let file = |d: &Arc<Inode>, name: &str, v: String| {
        let b = v.into_bytes();
        let _ = d.add_child(name, Inode::new_gen(0o444, move || b.clone()));
    };
    for i in 0..n {
        let cd = ensure_dir(cpu_dir, &format!("cpu{i}"));
        let td = ensure_dir(&cd, "topology");
        let t = topo[i];
        let same = |f: &dyn Fn(&crate::cpu::Topo) -> bool| (0..n).filter(|&j| f(&topo[j])).fold(0u64, |m, j| m | 1 << j);
        let threads = same(&|o| o.package == t.package && o.core == t.core);
        let package = same(&|o| o.package == t.package);
        file(&td, "core_id", format!("{}\n", t.core));
        file(&td, "physical_package_id", format!("{}\n", t.package));
        file(&td, "cluster_id", format!("{}\n", t.package));
        file(&td, "die_id", String::from("0\n"));
        for (nm, m) in [("thread_siblings", threads), ("core_cpus", threads), ("core_siblings", package), ("package_cpus", package), ("cluster_cpus", package)] {
            file(&td, nm, format!("{:x}\n", m));
            file(&td, &format!("{nm}_list"), cpu_list(m));
        }
        let kd = ensure_dir(&cd, "cache");
        for (k, c) in caches.iter().enumerate() {
            let id = ensure_dir(&kd, &format!("index{k}"));
            file(&id, "level", format!("{}\n", c.level));
            file(&id, "type", format!("{}\n", c.type_name()));
            file(&id, "size", format!("{}K\n", c.size() >> 10));
            file(&id, "coherency_line_size", format!("{}\n", c.line));
            file(&id, "ways_of_associativity", format!("{}\n", c.ways));
            file(&id, "number_of_sets", format!("{}\n", c.sets));
            file(&id, "physical_line_partition", String::from("1\n"));
            // L1 is private; the first unified level (L2 on a Cortex-A53) is shared by the cluster
            let m = if c.level == 1 { 1u64 << i } else { package };
            file(&id, "shared_cpu_list", cpu_list(m));
            file(&id, "shared_cpu_map", format!("{:x}\n", m));
        }
    }
}

fn meminfo() -> String {
    crate::hardening::meminfo()
}

fn stat() -> String {
    let n = crate::smp::online().max(1) as u64;
    let t = sched::now_ns() / 10_000_000;
    let (mut u, mut sy) = (0u64, 0u64);
    for pid in task::all_pids() {
        if let Some(p) = task::find_proc(pid) {
            let (a, b) = cpu_ticks(&p);
            u += a;
            sy += b;
        }
    }
    let idle = (t * n).saturating_sub(u + sy);
    let mut s = format!("cpu  {u} 0 {sy} {idle} 0 0 0 0 0 0\n");
    for i in 0..n {
        s.push_str(&format!("cpu{i} {} 0 {} {} 0 0 0 0 0 0\n", u / n, sy / n, idle / n));
    }
    s.push_str(&format!("ctxt {}\nbtime {}\nprocesses {}\nprocs_running 1\nprocs_blocked 0\n", sched::switches(), crate::time::realtime_secs() - sched::now_ns() / 1_000_000_000, task::process_count()));
    s
}

/// /sys (minimal): the CPU lists glibc's `get_nprocs` and `sysconf(_SC_NPROCESSORS_ONLN)` read.
pub fn mount_sys(root: &Arc<Inode>) {
    let mut cur = ensure_dir(root, "sys");
    for c in ["devices", "system", "cpu"] {
        cur = ensure_dir(&cur, c);
    }
    mount_cpu_topology(&cur);
    let range = || {
        let n = crate::smp::online().max(1);
        if n == 1 { String::from("0\n") } else { format!("0-{}\n", n - 1) }
    };
    for name in ["online", "possible", "present"] {
        let _ = cur.add_child(name, Inode::new_gen(0o444, move || range().into_bytes()));
    }
    let _ = cur.add_child("kernel_max", Inode::new_gen(0o444, || b"63\n".to_vec()));
    mount_sys_backlight(root);
    crate::drm::mount_sysfs(root);
}

/// /sys/class/backlight/pomelo-fb: the software backlight of the virtio-gpu scanout.  `brightness` (0..100, 100 = full) is only a
/// number the kernel keeps; pomelo-fbbridge (which copies the compositor's frames to /dev/fb0) applies it while copying, the way a
/// panel's backlight would dim the picture.  Same files as a real backlight class device, so brightnessctl / the desktop's slider work.
fn mount_sys_backlight(root: &Arc<Inode>) {
    if crate::drivers::gpu::get().is_none() {
        return;
    }
    let mut cur = ensure_dir(root, "sys");
    for c in ["class", "backlight", "pomelo-fb"] {
        cur = ensure_dir(&cur, c);
    }
    let get = || format!("{}\n", crate::drivers::gpu::brightness()).into_bytes();
    let _ = cur.add_child("brightness", Inode::new_ctl(0o644, get, |b| {
        let v: u32 = core::str::from_utf8(b).map_err(|_| crate::errno::EINVAL)?.trim().parse().map_err(|_| crate::errno::EINVAL)?;
        if v > 100 {
            return Err(crate::errno::EINVAL);
        }
        crate::drivers::gpu::set_brightness(v);
        Ok(())
    }));
    let _ = cur.add_child("actual_brightness", Inode::new_gen(0o444, get));
    let _ = cur.add_child("max_brightness", Inode::new_gen(0o444, || b"100\n".to_vec()));
    let _ = cur.add_child("type", Inode::new_gen(0o444, || b"firmware\n".to_vec()));
    let _ = cur.add_child("bl_power", Inode::new_gen(0o444, || b"0\n".to_vec()));
}
