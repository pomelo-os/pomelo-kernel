// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! pomelo-flash: writes an image to an SD card / USB disk and verifies it by reading it back.
//!   pomelo-flash list
//!   pomelo-flash write <image> <device> [--dry-run] [--confirm <name>] [--allow-file] [--allow-fixed]
//!   pomelo-flash verify <image> <device>
//! Safety rules (checked before the device is opened for writing): the target must be a block device that is
//! removable (or --allow-fixed), none of its partitions may be mounted, it must not hold the root filesystem, it must be
//! at least as large as the image, and the user must type the device name (or pass --confirm <name>).
mod sha256;
use sha256::{hex, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::io::AsRawFd;

const CHUNK: usize = 1 << 20;

pub struct Disk { pub name: String, pub size: u64, pub removable: bool, pub model: String }

fn sysread(p: &str) -> String { fs::read_to_string(p).map(|s| s.trim().to_string()).unwrap_or_default() }

pub fn disks() -> Vec<Disk> {
    let mut v = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/block") {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("loop") || n.starts_with("ram") || n.starts_with("zram") || n.starts_with("dm-") { continue; }
            let sectors: u64 = sysread(&format!("/sys/block/{n}/size")).parse().unwrap_or(0);
            v.push(Disk { removable: sysread(&format!("/sys/block/{n}/removable")) == "1", model: sysread(&format!("/sys/block/{n}/device/model")), size: sectors * 512, name: n });
        }
    }
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// Mounted filesystems whose source device belongs to disk `name` (the disk itself or a partition of it).
pub fn mounted_on(name: &str, mounts: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in mounts.lines() {
        let mut f = l.split_whitespace();
        let (Some(src), Some(mp)) = (f.next(), f.next()) else { continue };
        let Some(base) = src.strip_prefix("/dev/") else { continue };
        if belongs(base, name) { out.push(format!("{src} on {mp}")); }
    }
    out
}

/// `sda1` and `sda` belong to `sda`; `nvme0n1p2` to `nvme0n1`; `mmcblk0p1` to `mmcblk0`; `sdab1` does not belong to `sda`.
pub fn belongs(part: &str, disk: &str) -> bool {
    if part == disk { return true; }
    let Some(rest) = part.strip_prefix(disk) else { return false };
    let digit_end = disk.chars().last().is_some_and(|c| c.is_ascii_digit());
    if digit_end { rest.strip_prefix('p').is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit())) }
    else { !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) }
}

fn human(n: u64) -> String { if n >= 1 << 30 { format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64) } else { format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64) } }


unsafe extern "C" { fn posix_fadvise(fd: i32, off: i64, len: i64, advice: i32) -> i32; }

fn hash_prefix(f: &mut File, n: u64) -> io::Result<String> {
    f.seek(SeekFrom::Start(0))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut left = n;
    while left > 0 {
        let k = (left as usize).min(CHUNK);
        f.read_exact(&mut buf[..k])?;
        h.update(&buf[..k]);
        left -= k as u64;
    }
    Ok(hex(&h.finish()))
}

fn verify(image: &str, dev: &str) -> io::Result<bool> {
    let mut img = File::open(image)?;
    let n = img.metadata()?.len();
    let want = hash_prefix(&mut img, n)?;
    let mut d = File::open(dev)?;
    unsafe { posix_fadvise(d.as_raw_fd(), 0, 0, 4) }; // POSIX_FADV_DONTNEED: read from the medium, not the page cache
    let got = hash_prefix(&mut d, n)?;
    println!("image  sha256 {want}\ndevice sha256 {got}");
    Ok(want == got)
}

fn write(image: &str, dev: &str, dry: bool, confirm: Option<String>, allow_file: bool, allow_fixed: bool) -> Result<(), String> {
    let e = |x: io::Error| x.to_string();
    let md = fs::metadata(dev).map_err(|x| format!("{dev}: {x}"))?;
    let imgmd = fs::metadata(image).map_err(|x| format!("{image}: {x}"))?;
    if !imgmd.is_file() { return Err(format!("{image} is not a regular file")); }
    let isblk = md.file_type().is_block_device();
    if !isblk && !(allow_file && md.is_file()) { return Err(format!("{dev} is not a block device (--allow-file permits a regular file, for tests)")); }
    let mut size = md.len();
    if isblk {
        let name = dev.strip_prefix("/dev/").ok_or("device must be under /dev")?.to_string();
        let disk = disks().into_iter().find(|d| d.name == name).ok_or(format!("{name} is a partition or not a whole disk; give the whole disk (e.g. /dev/sdb, /dev/mmcblk0)"))?;
        size = disk.size;
        if !disk.removable && !allow_fixed { return Err(format!("{name} is not removable; refusing (--allow-fixed overrides, do not use it on a system disk)")); }
        let m = mounted_on(&name, &sysread_all("/proc/mounts"));
        if !m.is_empty() { return Err(format!("{name} has mounted filesystems: {}", m.join(", "))); }
        println!("target {dev}: {} {}, removable={}", disk.model, human(disk.size), disk.removable);
    } else { println!("target file {dev}: {}", human(size)); }
    if imgmd.len() > size { return Err(format!("image is {} but the target is only {}", human(imgmd.len()), human(size))); }
    if imgmd.len() == 0 { return Err("image is empty".into()); }
    println!("image  {image}: {} ({} bytes)", human(imgmd.len()), imgmd.len());
    if dry { println!("dry run: all checks passed, nothing written"); return Ok(()); }
    let typed = match confirm {
        Some(c) => c,
        None => { print!("ALL DATA ON {dev} WILL BE LOST. Type the device name ({}) to continue: ", dev.rsplit('/').next().unwrap()); io::stdout().flush().ok(); let mut s = String::new(); io::stdin().read_line(&mut s).map_err(e)?; s.trim().to_string() }
    };
    if typed != dev.rsplit('/').next().unwrap() && typed != dev { return Err("confirmation did not match; nothing written".into()); }

    let mut img = File::open(image).map_err(e)?;
    let mut out = OpenOptions::new().write(true).open(dev).map_err(|x| format!("{dev}: {x} (root needed?)"))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;
    let mut last = 0;
    loop {
        let k = img.read(&mut buf).map_err(e)?;
        if k == 0 { break; }
        out.write_all(&buf[..k]).map_err(e)?;
        h.update(&buf[..k]);
        done += k as u64;
        let pct = (done * 100 / imgmd.len()) as usize;
        if pct != last { eprint!("\rwriting {pct}%"); last = pct; }
    }
    eprintln!();
    out.sync_all().map_err(e)?;
    drop(out);
    let want = hex(&h.finish());
    let mut d = File::open(dev).map_err(e)?;
    unsafe { posix_fadvise(d.as_raw_fd(), 0, 0, 4) };
    let got = hash_prefix(&mut d, done).map_err(e)?;
    if want != got { return Err(format!("VERIFY FAILED: wrote sha256 {want}, read back {got}")); }
    println!("wrote {done} bytes, read-back sha256 {got}: OK");
    Ok(())
}

fn sysread_all(p: &str) -> String { fs::read_to_string(p).unwrap_or_default() }

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let flag = |n: &str| a.iter().any(|x| x == n);
    let val = |n: &str| a.iter().position(|x| x == n).and_then(|i| a.get(i + 1)).cloned();
    let pos: Vec<&String> = { let mut v = Vec::new(); let mut skip = false; for x in a.iter().skip(1) { if skip { skip = false; continue; } if x == "--confirm" { skip = true; continue; } if !x.starts_with("--") { v.push(x); } } v };
    let code = match a.first().map(String::as_str) {
        Some("list") => { for d in disks() { println!("/dev/{:<10} {:>10}  removable={} {}", d.name, human(d.size), d.removable as u8, d.model); } 0 }
        Some("write") if pos.len() == 2 => match write(pos[0], pos[1], flag("--dry-run"), val("--confirm"), flag("--allow-file"), flag("--allow-fixed")) { Ok(()) => 0, Err(m) => { eprintln!("error: {m}"); 1 } },
        Some("verify") if pos.len() == 2 => match verify(pos[0], pos[1]) { Ok(true) => { println!("MATCH"); 0 } Ok(false) => { println!("MISMATCH"); 2 } Err(x) => { eprintln!("error: {x}"); 1 } },
        _ => { eprintln!("usage: pomelo-flash list | write <image> <device> [--dry-run] [--confirm <name>] [--allow-file] [--allow-fixed] | verify <image> <device>"); 64 }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn partition_names() {
        assert!(belongs("sda", "sda")); assert!(belongs("sda1", "sda")); assert!(!belongs("sdab1", "sda")); assert!(!belongs("sdb1", "sda"));
        assert!(belongs("nvme0n1p2", "nvme0n1")); assert!(!belongs("nvme0n10", "nvme0n1")); assert!(belongs("mmcblk0p1", "mmcblk0"));
        assert!(!belongs("mmcblk01", "mmcblk0"));
    }
    #[test] fn mounts() {
        let m = "/dev/sda1 /boot ext4 rw 0 0\n/dev/sdb2 /mnt ext4 rw 0 0\ntmpfs /tmp tmpfs rw 0 0\n/dev/mmcblk0p1 /media/x vfat rw 0 0\n";
        assert_eq!(mounted_on("sda", m), vec!["/dev/sda1 on /boot"]);
        assert_eq!(mounted_on("mmcblk0", m).len(), 1);
        assert!(mounted_on("sdc", m).is_empty());
    }
}
