// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `/proc`: a synthetic, read-only view of kernel and process state.
//!
//! Nothing here is stored: every lookup generates its answer from live data,
//! and opening a file takes a snapshot of its contents at that moment.
//! Only the entries commonly needed by user space are provided.

use super::{FileObject, POLLIN, POLLOUT, dirent_len, push_dirent, ramfs};
use crate::arch::pic;
use crate::errno::*;
use crate::mm::phys;
use crate::sync::Spinlock;
use crate::task::{self, Process};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt::Write;
use core::sync::atomic::Ordering;

const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;

pub enum Node {
    Dir(Vec<(String, u8)>),
    File(Vec<u8>),
    Link(String),
}

/// Is `path` (absolute, normalised) inside /proc?
pub fn covers(path: &str) -> bool {
    path == "/proc" || path.starts_with("/proc/") || path == "/sys" || path.starts_with("/sys/")
}

fn dir(names: &[(&str, u8)]) -> Node {
    Node::Dir(names.iter().map(|(n, t)| (n.to_string(), *t)).collect())
}

fn file(text: String) -> Node {
    Node::File(text.into_bytes())
}

/// Look up `path` (absolute, normalised, inside /proc).
pub fn lookup(path: &str) -> Result<Node, Errno> {
    if path == "/sys" || path.starts_with("/sys/") {
        return super::sysfs::lookup(path);
    }
    let rest = path.strip_prefix("/proc").ok_or(ENOENT)?.trim_start_matches('/');
    let mut parts = rest.split('/').filter(|p| !p.is_empty());
    let Some(first) = parts.next() else {
        let mut entries: Vec<(String, u8)> = [
            "cmdline", "cpuinfo", "cpuinfo_raw", "hypervisor", "smp", "pomelo_syscalls", "pomelo_mmstat", "pomelo_bklhold", "pomelo_ktrace", "pomelo_ktmark", "pomelofs_stat", "filesystems", "firmware", "fsprobe", "interrupts", "iommu", "kmsg", "kvm", "loadavg", "meminfo", "modules", "mounts", "nvme", "partinfo", "partitions", "pomelo_boot_times", "pomelo_splash", "stat", "uptime", "version", "vmstat",
        ]
        .iter()
        .map(|n| (n.to_string(), DT_REG))
        .collect();
        #[cfg(feature = "bklprof")]
        entries.push(("pomelo_bklprof".to_string(), DT_REG));
        entries.push(("self".to_string(), DT_LNK));
        entries.push(("sys".to_string(), DT_DIR));
        entries.push(("pressure".to_string(), DT_DIR));
        entries.push(("net".to_string(), DT_DIR));
        entries.extend(task::pids().into_iter().map(|pid| (pid.to_string(), DT_DIR)));
        return Ok(Node::Dir(entries));
    };
    let remainder: Vec<&str> = parts.collect();
    if first == "self" {
        let pid = task::current().pid;
        return if remainder.is_empty() { Ok(Node::Link(pid.to_string())) } else { process(pid, &remainder) };
    }
    if let Ok(pid) = first.parse::<u32>() {
        return process(pid, &remainder);
    }
    if first == "sys" {
        return sysctl(&remainder);
    }
    if first == "net" {
        return netdir(&remainder);
    }
    if first == "pressure" {
        return match remainder.as_slice() {
            [] => Ok(Node::Dir(alloc::vec![("cpu".to_string(), DT_REG)])),
            ["cpu"] => Ok(file(task::psi::cpu_text())),
            _ => Err(ENOENT),
        };
    }
    if !remainder.is_empty() {
        return Err(ENOTDIR);
    }
    let (free, total) = phys::stats();
    let ticks = pic::ticks();
    Ok(file(match first {
        "meminfo" => format!(
            "MemTotal:       {:>8} kB\nMemFree:        {:>8} kB\nMemAvailable:   {:>8} kB\nBuffers:               0 kB\nCached:         {:>8} kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\nHugePages_Total:       0\nHugePages_Free:        0\nHugePages_Rsvd:        0\nHugePages_Surp:        0\nHugepagesize:       2048 kB\nHugetlb:               0 kB\nAnonHugePages:         0 kB\n",
            total * 4,
            free * 4,
            // The page cache has no reclaim: its pages (clean file data included) cannot be given back, so they are not
            // "available" (docs/scheduler.md).  MemAvailable is therefore MemFree.
            free * 4,
            ramfs::cache_pages() * 4
        ),
        "cpuinfo" => crate::arch::cpuinfo::machine().cpuinfo(crate::arch::cpuinfo::tsc_khz(), false),
        // Pomelo-specific: the same with every flag the hardware reports, not only those user space can use.
        "cpuinfo_raw" => crate::arch::cpuinfo::machine().cpuinfo(crate::arch::cpuinfo::tsc_khz(), true),
        "hypervisor" => crate::arch::cpuinfo::hypervisor(),
        "iommu" => crate::drivers::iommu::proc_text(),
        "nvme" => crate::drivers::nvme::proc_text(),
        "kvm" => crate::virt::proc_text(),
        "smp" => {
            // Pomelo-specific: per-CPU state of the multi-processor start-up.
            let n = crate::arch::smp::online();
            let mut text = format!("present {}\nonline {}\n", crate::arch::smp::present(), n);
            for i in 0..n {
                let (apic, ticks, ipis) = crate::arch::smp::stats(i);
                let _ = writeln!(text, "cpu {i} apic {apic} ticks {ticks} ipis {ipis} switches {}", task::switches(i));
            }
            text
        }
        "pomelo_syscalls" => crate::diag::text(),
        "pomelo_mmstat" => crate::diag::mm_text(),
        "pomelo_bklhold" => crate::diag::hold_text() + &crate::drivers::usb::stats_text(),
        #[cfg(feature = "bklprof")]
        "pomelo_bklprof" => crate::bklprof::text(),
        "pomelofs_stat" => super::pomelofs::prof::text(),
        "pomelo_ktmark" => crate::diag::kt_mark_text(),
        "pomelo_ktrace" => crate::diag::kt_text(),
        "uptime" => format!("{}.{:02} {}.{:02}\n", ticks / pic::HZ, ticks % pic::HZ, ticks / pic::HZ, ticks % pic::HZ),
        "loadavg" => super::procstat::loadavg_text(),
        // The counters `vmstat`/libproc2 insist on; only the memory ones exist (pages of 4 KiB), the paging and swap counters are 0.
        "vmstat" => {
            let cache = ramfs::cache_pages();
            format!(
                "nr_free_pages {free}\nnr_file_pages {cache}\nnr_anon_pages {anon}\npgpgin 0\npgpgout 0\npswpin 0\npswpout 0\npgfault 0\npgmajfault 0\n",
                anon = (total - free).saturating_sub(cache as usize)
            )
        }
        "stat" => super::procstat::stat_text(),
        "interrupts" => {
            let n = crate::arch::smp::online();
            let mut text = String::from("          ");
            for i in 0..n {
                let _ = write!(text, " {:>10}", alloc::format!("CPU{i}"));
            }
            text.push('\n');
            for (vector, _) in crate::arch::apic::counts(0) {
                let name = match vector {
                    32 => "timer",
                    33 => "keyboard",
                    36 => "serial",
                    224..=239 => "spurious (legacy PIC)",
                    240 => "local APIC timer (application processors)",
                    241 => "IPI (reschedule)",
                    255 => "spurious (local APIC)",
                    _ => "",
                };
                let _ = write!(text, "{:>4}:", vector);
                for i in 0..n {
                    let c = crate::arch::apic::counts(i).find(|&(v, _)| v == vector).map_or(0, |x| x.1);
                    let _ = write!(text, " {:>10}", c);
                }
                let _ = writeln!(text, "   {}", name);
            }
            text
        }
        "cmdline" => format!("{}\n", crate::arch::pvh::boot_cmdline()),
        "firmware" => crate::arch::uefi::describe(),
        "version" => format!("Linux version 7.3.5-pomelo (Pomelo {} Rust kernel)\n", env!("CARGO_PKG_VERSION")),
        "mounts" => {
            let mounts = crate::fs::mount::list();
            // After pivot_root the table has its own "/" entry.
            let mut text = String::from(if mounts.iter().any(|m| m.1 == "/") { "" } else { "rootfs / rootfs rw 0 0\n" });
            text.push_str("proc /proc proc rw,nosuid,nodev,noexec 0 0\n");
            for (source, target, fstype, flags) in mounts {
                let mut options = String::from(if flags & crate::fs::mount::MS_RDONLY != 0 { "ro" } else { "rw" });
                for (bit, name) in [
                    (crate::fs::mount::MS_NOSUID, ",nosuid"),
                    (crate::fs::mount::MS_NODEV, ",nodev"),
                    (crate::fs::mount::MS_NOEXEC, ",noexec"),
                ] {
                    if flags & bit != 0 {
                        options.push_str(name);
                    }
                }
                let _ = writeln!(text, "{} {} {} {} 0 0", source, target, fstype, options);
            }
            text
        }
        "modules" => crate::drivers::devreg::proc_modules(),
        "partitions" => crate::drivers::part::proc_partitions(),
        "fsprobe" => crate::drivers::part::proc_probe(),
        "partinfo" => crate::drivers::part::proc_partinfo(),
        // the boot log ring (also behind dmesg), boot stage times, and the splash control file (docs/BOOT.md)
        "kmsg" => String::from_utf8_lossy(&crate::console::kmsg(usize::MAX)).into_owned(),
        "pomelo_boot_times" => crate::boottime::proc_text(),
        "pomelo_splash" => String::from("write: desktop | shutdown | restart | log | mark <stage>\n"),
        "filesystems" => {
            let mut text = String::from("nodev\trootfs\nnodev\tproc\n");
            for name in crate::fs::mount::TYPES {
                let _ = writeln!(text, "{}\t{}", if *name == "tmpfs" { "nodev" } else { "" }, name);
            }
            text
        }
        _ => return Err(ENOENT),
    }))
}

fn sysctl(parts: &[&str]) -> Result<Node, Errno> {
    match parts {
        [] => Ok(dir(&[("kernel", DT_DIR), ("vm", DT_DIR), ("dev", DT_DIR)])),
        // TIOCSTI (injecting input into a terminal) is root-only here (src/fs/pty.rs), which is what dev.tty.legacy_tiocsti = 0 means on Linux:
        // shadow's su reads it and keeps the controlling terminal of the shell it starts instead of dropping it with setsid().
        ["dev"] => Ok(dir(&[("tty", DT_DIR)])),
        ["dev", "tty"] => Ok(dir(&[("legacy_tiocsti", DT_REG)])),
        ["dev", "tty", "legacy_tiocsti"] => Ok(file(String::from("0\n"))),
        ["kernel"] => Ok(dir(&[("hostname", DT_REG), ("osrelease", DT_REG), ("ostype", DT_REG), ("pid_max", DT_REG)])),
        ["vm"] => Ok(dir(&[("overcommit_memory", DT_REG)])),
        ["kernel", "osrelease"] => Ok(file(String::from("7.3.5-pomelo\n"))),
        ["kernel", "ostype"] => Ok(file(String::from("Linux\n"))),
        ["kernel", "hostname"] => Ok(file(alloc::format!("{}\n", crate::syscall::hostname()))),
        ["kernel", "pid_max"] => Ok(file(String::from("4194304\n"))),
        ["vm", "overcommit_memory"] => Ok(file(String::from("0\n"))),
        _ => Err(ENOENT),
    }
}

fn comm(p: &Process) -> String {
    p.comm.lock().clone()
}

fn state(p: &Process, pid: u32) -> (char, &'static str) {
    if p.is_zombie() {
        ('Z', "Z (zombie)")
    } else if p.is_stopped() {
        ('T', "T (stopped)")
    } else if task::threads_where(|t| t.proc.pid == pid).iter().any(|t| t.state_char() == 'R') {
        ('R', "R (running)")
    } else {
        ('S', "S (sleeping)")
    }
}

/// The thread `tid` of process `p` (for /proc/PID/task/TID).
fn task_thread(p: &Arc<Process>, tid: &str) -> Result<Arc<task::Thread>, Errno> {
    let tid: u32 = tid.parse().map_err(|_| ENOENT)?;
    task::find_thread(tid).filter(|t| Arc::ptr_eq(&t.proc, p)).ok_or(ENOENT)
}

/// /proc/PID/status, or /proc/PID/task/TID/status for one thread (its state and CPU mask).
fn status_text(p: &Arc<Process>, pid: u32, thread: Option<&Arc<task::Thread>>) -> String {
    let cred = p.cred.lock().clone();
    let vsize = p.mm.lock().as_ref().map_or(0, |mm| mm.mapped_bytes());
    let main = if thread.is_none() { task::find_thread(pid) } else { None };
    let mask = thread.or(main.as_ref()).map_or(crate::arch::cpumask::CpuMask::ALL, |t| t.affinity.load());
    let state = match thread {
        Some(t) if !p.is_zombie() && !p.is_stopped() => match t.state_char() {
            'R' => "R (running)",
            'Z' => "Z (zombie)",
            _ => "S (sleeping)",
        },
        _ => state(p, pid).1,
    };
    format!(
        "Name:\t{}\nState:\t{}\nTgid:\t{}\nPid:\t{}\nPPid:\t{}\nUid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\n{}Threads:\t{}\n{}",
        comm(p),
        state,
        pid,
        thread.map_or(pid, |t| t.tid),
        p.ppid.load(Ordering::Relaxed),
        cred.ruid,
        cred.euid,
        cred.suid,
        cred.euid,
        cred.rgid,
        cred.egid,
        cred.sgid,
        cred.egid,
        vm_lines(p, vsize),
        p.thread_count(),
        super::procstat::allowed_status(&mask)
    )
}

fn process(pid: u32, parts: &[&str]) -> Result<Node, Errno> {
    let p = task::find_process(pid).ok_or(ENOENT)?;
    let ppid = p.ppid.load(Ordering::Relaxed);
    match parts {
        [] => Ok(dir(&[
            ("cmdline", DT_REG),
            ("comm", DT_REG),
            ("cwd", DT_LNK),
            ("environ", DT_REG),
            ("exe", DT_LNK),
            ("fd", DT_DIR),
            ("fdinfo", DT_DIR),
            ("maps", DT_REG),
            ("mountinfo", DT_REG),
            ("mounts", DT_REG),
            ("oom_score", DT_REG),
            ("oom_score_adj", DT_REG),
            ("root", DT_LNK),
            ("stat", DT_REG),
            ("statm", DT_REG),
            ("sched", DT_REG),
            ("status", DT_REG),
            ("task", DT_DIR),
        ])),
        ["exe"] => {
            let exe = p.exe.lock().clone();
            if exe.is_empty() { Err(ENOENT) } else { Ok(Node::Link(exe)) }
        }
        ["cwd"] => Ok(Node::Link(p.cwd.lock().clone())),
        ["root"] => Ok(Node::Link(String::from("/"))),
        ["mountinfo"] => Ok(file(crate::fs::mount::mountinfo())),
        ["mounts"] => lookup("/proc/mounts"),
        ["cmdline"] => Ok(Node::File(p.cmdline.lock().clone())),
        ["oom_score_adj"] => Ok(file(format!("{}\n", p.oom_adj.load(Ordering::Relaxed)))),
        ["oom_score"] => Ok(file(format!("{}\n", task::oom::score(&p).max(0)))),
        ["environ"] => Ok(Node::File(Vec::new())),
        ["comm"] => Ok(file(format!("{}\n", comm(&p)))),
        ["stat"] => Ok(file(super::procstat::stat_line(&p, pid, None, &comm(&p), state(&p, pid).0))),
        ["sched"] => Ok(file(super::procstat::sched_text(&task::find_thread(pid).ok_or(ENOENT)?, &comm(&p)))),
        ["task"] => {
            let mut tids: Vec<u32> = task::threads_of(&p).iter().map(|t| t.tid).collect();
            tids.sort_unstable();
            Ok(Node::Dir(tids.into_iter().map(|t| (t.to_string(), DT_DIR)).collect()))
        }
        ["task", tid] => {
            task_thread(&p, tid)?;
            Ok(dir(&[("comm", DT_REG), ("sched", DT_REG), ("stat", DT_REG), ("status", DT_REG)]))
        }
        ["task", tid, what] => {
            let t = task_thread(&p, tid)?;
            match *what {
                "comm" => Ok(file(format!("{}\n", comm(&p)))),
                "sched" => Ok(file(super::procstat::sched_text(&t, &comm(&p)))),
                "stat" => {
                    let st = if p.is_zombie() { 'Z' } else if p.is_stopped() { 'T' } else { t.state_char() };
                    Ok(file(super::procstat::stat_line(&p, pid, Some(&t), &comm(&p), st)))
                }
                "status" => Ok(file(status_text(&p, pid, Some(&t)))),
                _ => Err(ENOENT),
            }
        }
        ["statm"] => {
            let pages = p.mm.lock().as_ref().map_or(0, |mm| mm.mapped_bytes()) / 4096;
            let rss = p.mm.read().as_ref().map_or(0, |mm| mm.rss_pages().0);
            Ok(file(format!("{} {} 0 0 0 0 0\n", pages, rss)))
        }
        ["status"] => Ok(file(status_text(&p, pid, None))),
        ["maps"] => {
            let mut text = String::new();
            if let Some(mm) = p.mm.lock().as_ref() {
                for r in mm.regions() {
                    let _ = writeln!(
                        text,
                        "{:08x}-{:08x} {}{}{}{} {:08x} 00:01 {:<10} {}",
                        r.start,
                        r.end,
                        if r.read { 'r' } else { '-' },
                        if r.write { 'w' } else { '-' },
                        if r.exec { 'x' } else { '-' },
                        if r.shared { 's' } else { 'p' },
                        r.offset,
                        r.ino,
                        r.name
                    );
                }
            }
            Ok(file(text))
        }
        ["fd"] => {
            let fds = p.files.lock().open_fds();
            Ok(Node::Dir(fds.into_iter().map(|fd| (fd.to_string(), DT_LNK)).collect()))
        }
        ["fdinfo"] => {
            let fds = p.files.lock().open_fds();
            Ok(Node::Dir(fds.into_iter().map(|fd| (fd.to_string(), DT_REG)).collect()))
        }
        ["fdinfo", n] => {
            let fd: u64 = n.parse().map_err(|_| ENOENT)?;
            let f = p.files.lock().get(fd).map_err(|_| ENOENT)?;
            Ok(file(format!("pos:\t0\nflags:\t0{:o}\nmnt_id:\t1\nino:\t0\n", f.flags())))
        }
        ["fd", n] => {
            let fd: u64 = n.parse().map_err(|_| ENOENT)?;
            let f = p.files.lock().get(fd).map_err(|_| ENOENT)?;
            Ok(Node::Link(f.describe()))
        }
        _ => Err(ENOENT),
    }
}

/// If `path` names a /proc symlink with an absolute target, return the target.
/// Lets `open`, `stat` and `execve` follow links such as `/proc/self/exe`.
pub fn follow(path: &str) -> Option<String> {
    if !covers(path) {
        return None;
    }
    if path.starts_with("/sys/") {
        return super::sysfs::follow(path);
    }
    match lookup(path) {
        Ok(Node::Link(target)) if target.starts_with('/') => Some(target),
        // "/proc/self" -> "<pid>"
        Ok(Node::Link(target)) if path == "/proc/self" => Some(format!("/proc/{}", target)),
        _ => None,
    }
}

/// Resolve the leading `/proc/self` component so the rest can be looked up.
pub fn canonical(path: &str) -> String {
    match path.strip_prefix("/proc/self/") {
        // "/proc/self" itself stays as it is: it is a symlink that lstat/readlink must see.
        Some(rest) => format!("/proc/{}/{}", task::current().pid, rest),
        None => String::from(path),
    }
}

/// `st_mode` for a /proc node.
/// `/proc/PID/oom_score_adj` -> PID (the one writable per-process file).
pub fn oom_adj_pid(path: &str) -> Option<u32> {
    path.strip_prefix("/proc/")?.strip_suffix("/oom_score_adj")?.parse().ok()
}

/// May the calling process open `abs` (a canonical /proc path)?  Root may open everything.  Others: the kernel log, hardware and
/// diagnostics files (kmsg, kvm, iommu, firmware, interrupts, pomelo_* ...) are root-only; of another user's processes only
/// stat / statm / status / cmdline / comm are readable (environ, maps, fd, mem ... are owner or root: Linux's ptrace check).
pub fn check_open(abs: &str) -> Result<(), Errno> {
    let Some(c) = task::fs_cred() else { return Ok(()) };
    if c.euid == 0 {
        return Ok(());
    }
    let Some(rest) = abs.strip_prefix("/proc/") else { return Ok(()) };
    let mut parts = rest.split('/');
    let first = parts.next().unwrap_or("");
    const ROOT_ONLY: &[&str] = &["kmsg", "kvm", "iommu", "firmware", "fsprobe", "interrupts", "nvme", "partinfo"];
    if ROOT_ONLY.contains(&first) || (first.starts_with("pomelo_") && first != "pomelo_splash") || first == "pomelofs_stat" {
        return Err(EACCES);
    }
    if let Ok(pid) = first.parse::<u32>() {
        let owner = task::find_process(pid).map(|p| p.cred.lock().ruid);
        if owner.is_some_and(|o| o != c.euid && o != c.ruid) {
            let mut leaf = parts.next().unwrap_or("");
            if leaf == "task" {
                parts.next(); // the tid
                leaf = parts.next().unwrap_or("");
            }
            if !matches!(leaf, "" | "stat" | "statm" | "status" | "cmdline" | "comm" | "sched") {
                return Err(EACCES);
            }
        }
    }
    Ok(())
}

pub fn mode(node: &Node) -> u32 {
    match node {
        Node::Dir(_) => ramfs::S_IFDIR | 0o555,
        Node::File(_) => ramfs::S_IFREG | 0o444,
        Node::Link(_) => ramfs::S_IFLNK | 0o777,
    }
}

/// An opened /proc file or directory: its contents as of `open`.
pub struct Snapshot {
    data: Spinlock<Vec<u8>>,
    /// The /proc path the contents came from: rewinding (`lseek(fd, 0, SEEK_SET)`, `rewind()`) produces them again, as Linux's
    /// seq_file does (procps keeps /proc/stat open and rewinds it for every sample).
    path: String,
    /// For a directory: its /proc path.  The listing is produced when reading
    /// starts (or restarts), so that e.g. `/proc/self/fd` includes the
    /// descriptor it is being read through.
    dir: Option<String>,
    entries: Spinlock<Vec<(String, u8)>>,
    pos: Spinlock<usize>,
    /// Writable control file (`/proc/pomelo_splash`).
    ctl: Option<fn(&[u8])>,
    /// Writable control file that can refuse (`/proc/net/netctl`: root only).
    ctl2: Option<fn(&[u8]) -> Result<(), Errno>>,
}

/// Write to /proc/net/netctl: the network settings commands (root only), see `net::netctl_command`.
fn netctl_write(buf: &[u8]) -> Result<(), Errno> {
    if task::fs_cred().is_some_and(|c| c.euid != 0) {
        return Err(EPERM);
    }
    let text = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
    crate::net::netctl_command(text.trim())
}

impl Snapshot {
    pub fn new(node: Node, path: &str) -> Result<Arc<Snapshot>, Errno> {
        let (data, dir) = match node {
            Node::File(data) => (data, None),
            Node::Dir(_) => (Vec::new(), Some(String::from(path))),
            Node::Link(_) => return Err(ELOOP),
        };
        let ctl: Option<fn(&[u8])> = if path == "/proc/pomelo_splash" { Some(crate::splash::control) } else { None };
        let ctl2: Option<fn(&[u8]) -> Result<(), Errno>> = if path == "/proc/net/netctl" { Some(netctl_write) } else { None };
        Ok(Arc::new(Snapshot { data: Spinlock::new(data), path: String::from(path), dir, entries: Spinlock::new(Vec::new()), pos: Spinlock::new(0), ctl, ctl2 }))
    }
}

impl FileObject for Snapshot {
    fn read(&self, out: &mut [u8], _nonblock: bool) -> Result<usize, Errno> {
        if self.dir.is_some() {
            return Err(EISDIR);
        }
        let mut pos = self.pos.lock();
        let data = self.data.lock();
        // lseek() may leave the offset past the end: that reads as end of file, never a bad slice.
        if *pos >= data.len() {
            return Ok(0);
        }
        let n = out.len().min(data.len() - *pos);
        out[..n].copy_from_slice(&data[*pos..*pos + n]);
        *pos += n;
        Ok(n)
    }

    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize, Errno> {
        if let Some(pid) = oom_adj_pid(&self.path) {
            return task::oom::set_adj(pid, buf).map(|_| buf.len());
        }
        if let Some(f) = self.ctl2 {
            return f(buf).map(|_| buf.len());
        }
        match self.ctl {
            Some(f) => {
                // The desktop user session stamps boot stages here (`mark panel-start`), so everybody may open the file, but only
                // root may change the splash picture (desktop / shutdown / restart / log): `mark <stage>` is all the others may write.
                if task::current().cred.lock().euid != 0 && !buf.starts_with(b"mark ") {
                    return Err(EPERM);
                }
                f(buf);
                Ok(buf.len())
            }
            None => Err(EACCES),
        }
    }

    fn poll(&self) -> u32 {
        POLLIN | POLLOUT
    }

    fn mode(&self) -> u32 {
        if self.dir.is_some() {
            ramfs::S_IFDIR | 0o555
        } else if self.ctl2.is_some() {
            ramfs::S_IFREG | 0o644
        } else if self.ctl.is_some() || oom_adj_pid(&self.path).is_some() {
            ramfs::S_IFREG | 0o644
        } else {
            ramfs::S_IFREG | 0o444
        }
    }

    fn label(&self) -> &'static str {
        "/proc"
    }

    fn getdents(&self, max: usize) -> Result<Vec<u8>, Errno> {
        let path = self.dir.as_ref().ok_or(ENOTDIR)?;
        let mut pos = self.pos.lock();
        let mut entries = self.entries.lock();
        if *pos == 0 {
            let Node::Dir(mut list) = lookup(path)? else { return Err(ENOTDIR) };
            list.insert(0, (String::from(".."), DT_DIR));
            list.insert(0, (String::from("."), DT_DIR));
            *entries = list;
        }
        let mut out = Vec::new();
        for (index, (name, dtype)) in entries.iter().enumerate().skip(*pos) {
            if out.len() + dirent_len(name) > max {
                if out.is_empty() {
                    return Err(EINVAL);
                }
                break;
            }
            let ino = if path.starts_with("/sys") && name != "." && name != ".." { super::sysfs::ino_of(&format!("{}/{}", path.trim_end_matches('/'), name)) } else { index as u64 + 1 };
            push_dirent(&mut out, ino, index as u64 + 1, *dtype, name);
            *pos = index + 1;
        }
        Ok(out)
    }

    fn is_dir(&self) -> bool {
        self.dir.is_some()
    }

    fn seek(&self, offset: i64, whence: u64) -> Result<u64, Errno> {
        let mut pos = self.pos.lock();
        let base = match whence {
            0 => 0,
            1 => *pos as i64,
            2 if self.dir.is_none() => self.data.lock().len() as i64,
            _ => return Err(EINVAL),
        };
        let new = base.checked_add(offset).filter(|&n| n >= 0).ok_or(EINVAL)?;
        // Directory positions are entry indices; only rewinding is meaningful.
        if self.dir.is_some() && new != 0 {
            return Err(EINVAL);
        }
        if new == 0 && self.dir.is_none() && self.ctl.is_none() && !self.path.is_empty() {
            // Rewound: the next read sees the current state, not the moment of open().
            if let Ok(Node::File(fresh)) = lookup(&self.path) {
                *self.data.lock() = fresh;
            }
        }
        *pos = new as usize;
        Ok(new as u64)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// /proc/net: interface statistics, routes and resolver settings.
fn netdir(parts: &[&str]) -> Result<Node, Errno> {
    let cfg = crate::net::config();
    match parts {
        [] => Ok(dir(&[("dev", DT_REG), ("route", DT_REG), ("resolv.conf", DT_REG), ("netctl", DT_REG), ("nic_info", DT_REG), ("if_inet6", DT_REG), ("ipv6_route", DT_REG), ("tcp", DT_REG), ("udp", DT_REG), ("tcp6", DT_REG), ("udp6", DT_REG), ("raw", DT_REG), ("raw6", DT_REG)])),
        ["if_inet6"] => {
            let mut t = String::new();
            for i in crate::net::ifaces::list() {
                for a in &i.addrs6 {
                    for b in a.addr {
                        let _ = write!(t, "{:02x}", b);
                    }
                    let _ = writeln!(t, " {:02x} {:02x} {:02x} {:02x} {:>8}", i.index, a.prefix, a.scope, a.flags, i.name);
                }
            }
            Ok(file(t))
        }
        ["ipv6_route"] => {
            let hex = |a: &[u8; 16]| a.iter().map(|b| alloc::format!("{:02x}", b)).collect::<String>();
            let zero = [0u8; 16];
            let mut t = String::new();
            for i in crate::net::ifaces::list() {
                for a in &i.addrs6 {
                    let mut d = a.addr;
                    for (n, byte) in d.iter_mut().enumerate() {
                        let bits = (a.prefix as usize).saturating_sub(n * 8).min(8);
                        *byte &= if bits == 0 { 0 } else { 0xffu8 << (8 - bits) };
                    }
                    let _ = writeln!(t, "{} {:02x} {} 00 {} {:08x} 00000001 00000000 {:08x} {}", hex(&d), a.prefix, hex(&zero), hex(&zero), if i.index == 1 { 0 } else { 256 }, 1u32, i.name);
                }
                if let Some(r) = i.router6 {
                    let _ = writeln!(t, "{} 00 {} 00 {} {:08x} 00000001 00000000 {:08x} {}", hex(&zero), hex(&zero), hex(&r), 1024, 3u32, i.name);
                }
            }
            Ok(file(t))
        }
        // Raw sockets are not listed (only the header, so that netstat is content).
        ["raw"] => Ok(file(String::from("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"))),
        ["raw6"] => Ok(file(String::from("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"))),
        ["tcp"] => Ok(file(crate::net::inet::proc_table(true, 4))),
        ["udp"] => Ok(file(crate::net::inet::proc_table(false, 4))),
        ["tcp6"] => Ok(file(crate::net::inet::proc_table(true, 6))),
        ["udp6"] => Ok(file(crate::net::inet::proc_table(false, 6))),
        ["nic_info"] => Ok(file(crate::drivers::net::all_info())),
        ["dev"] => {
            let mut t = String::from("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n");
            let _ = writeln!(t, "    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0");
            if let (Some(c), Some(s)) = (cfg.as_ref().filter(|c| c.has_nic), crate::net::nic_stats()) {
                let _ = writeln!(
                    t,
                    "{:>6}: {:>7} {:>7}    0 {:>4}    0     0          0         0 {:>8} {:>7}    0 {:>4}    0     0       0          0",
                    c.name, s.rx_bytes, s.rx_frames, s.rx_dropped, s.tx_bytes, s.tx_frames, s.tx_dropped
                );
            }
            Ok(file(t))
        }
        ["route"] => {
            let mut t = String::from("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n");
            if let Some(c) = cfg.as_ref().filter(|c| c.addr.is_some()) {
                let a = c.addr.unwrap_or([0; 4]);
                let mask: u32 = if c.prefix == 0 { 0 } else { u32::MAX << (32 - c.prefix as u32) };
                let net = u32::from_be_bytes(a) & mask;
                let le = |v: u32| v.swap_bytes();
                if let Some(r) = c.router {
                    let _ = writeln!(t, "{}\t00000000\t{:08X}\t0003\t0\t0\t0\t00000000\t0\t0\t0", c.name, le(u32::from_be_bytes(r)));
                }
                let _ = writeln!(t, "{}\t{:08X}\t00000000\t0001\t0\t0\t0\t{:08X}\t0\t0\t0", c.name, le(net), le(mask));
            }
            Ok(file(t))
        }
        ["resolv.conf"] => Ok(file(crate::net::resolv_conf())),
        ["netctl"] => Ok(file(crate::net::netctl_status())),
        _ => Err(ENOENT),
    }
}

/// The memory lines of /proc/PID/status (VmPeak ... VmStk; none for a zombie, like Linux).
fn vm_lines(p: &crate::task::Process, vsize: u64) -> String {
    let mm = p.mm.read();
    let Some(mm) = mm.as_ref() else { return String::new() };
    let (rss, hwm) = mm.rss_pages();
    let hwm = hwm.max(p.maxrss_pages.load(Ordering::Relaxed));
    let (size, peak) = mm.vsize_bytes();
    let (data, stack) = mm.data_stack_bytes();
    let _ = vsize;
    let locked = mm.locked_bytes();
    format!(
        "VmPeak:\t{:>8} kB\nVmSize:\t{:>8} kB\nVmLck:\t{:>8} kB\nVmHWM:\t{:>8} kB\nVmRSS:\t{:>8} kB\nVmData:\t{:>8} kB\nVmStk:\t{:>8} kB\n",
        peak / 1024,
        size / 1024,
        locked / 1024,
        hwm * 4,
        rss * 4,
        data / 1024,
        stack / 1024
    )
}
