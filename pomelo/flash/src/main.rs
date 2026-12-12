// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! pomelo-flash: writes OS images to SD cards / USB disks and to ESP32 boards, and verifies what it wrote.
//!   pomelo-flash list
//!   pomelo-flash write <image[.gz|.xz]> <device> [--dry-run] [--confirm <name>] [--allow-file] [--allow-fixed] [--no-prepass]
//!   pomelo-flash verify <image[.gz|.xz]> <device>
//!   pomelo-flash esp --port <tty> [--baud N] [--reset classic|usbjtag|none] [--flash-mb N] [--no-reboot] <addr> <file> ...
//!   pomelo-flash serve [--port N]          (browser interface on 127.0.0.1)
//!   pomelo-flash cat <image[.gz|.xz]>      (decompressed bytes to stdout)
//! Disk safety rules (checked before the device is opened for writing): the target must be a block device that is
//! removable (or --allow-fixed), none of its partitions may be mounted, it must be at least as large as the image, and
//! the user must type the device name (or pass --confirm <name>).  Compressed images are fully decoded and checked once
//! BEFORE the device is touched, so a corrupt download never reaches the card.
mod crc;
mod esp;
mod flate;
mod json;
mod lzma;
mod md5;
mod serial;
mod sha256;
mod web;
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

pub fn human(n: u64) -> String { if n >= 1 << 30 { format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64) } else { format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64) } }

unsafe extern "C" { fn posix_fadvise(fd: i32, off: i64, len: i64, advice: i32) -> i32; }

/// Opens an image, undoing gzip/xz compression by magic number.  Returns the reader, the size when known in advance
/// (raw files) and whether it is compressed.
pub fn open_image(path: &str) -> io::Result<(Box<dyn Read>, Option<u64>, bool)> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 6];
    let n = f.read(&mut magic)?;
    f.seek(SeekFrom::Start(0))?;
    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b { return Ok((Box::new(flate::Gzip::new(f)), None, true)); }
    if n >= 6 && magic == [0xfd, b'7', b'z', b'X', b'Z', 0] { return Ok((Box::new(lzma::Xz::new(f)), None, true)); }
    let len = f.metadata()?.len();
    Ok((Box::new(f), Some(len), false))
}

/// Decodes the whole image once: (sha256 hex, byte count).  Fails on any corruption the container can detect.
pub fn scan_image(path: &str, prog: &mut dyn FnMut(u64, Option<u64>)) -> io::Result<(String, u64)> {
    let (mut r, total, _) = open_image(path)?;
    let mut h = Sha256::new(); let mut buf = vec![0u8; CHUNK]; let mut n = 0u64;
    loop { let k = r.read(&mut buf)?; if k == 0 { break; } h.update(&buf[..k]); n += k as u64; prog(n, total); }
    Ok((hex(&h.finish()), n))
}

fn hash_device_prefix(dev: &str, n: u64, prog: &mut dyn FnMut(u64, Option<u64>)) -> io::Result<String> {
    let mut d = File::open(dev)?;
    unsafe { posix_fadvise(d.as_raw_fd(), 0, 0, 4) }; // POSIX_FADV_DONTNEED: read from the medium, not the page cache
    let mut h = Sha256::new(); let mut buf = vec![0u8; CHUNK]; let mut left = n;
    while left > 0 { let k = (left as usize).min(CHUNK); d.read_exact(&mut buf[..k])?; h.update(&buf[..k]); left -= k as u64; prog(n - left, Some(n)); }
    Ok(hex(&h.finish()))
}

pub fn verify(image: &str, dev: &str, say: &mut dyn FnMut(&str), prog: &mut dyn FnMut(u64, Option<u64>)) -> io::Result<bool> {
    let (want, n) = scan_image(image, prog)?;
    let got = hash_device_prefix(dev, n, prog)?;
    say(&format!("image  sha256 {want} ({n} bytes)\ndevice sha256 {got}"));
    Ok(want == got)
}

#[derive(Default, Clone)]
pub struct WriteOpts { pub dry: bool, pub confirm: Option<String>, pub allow_file: bool, pub allow_fixed: bool, pub no_prepass: bool }

pub fn write_image(image: &str, dev: &str, o: &WriteOpts, say: &mut dyn FnMut(&str), prog: &mut dyn FnMut(u64, Option<u64>)) -> Result<(), String> {
    let e = |x: io::Error| x.to_string();
    let md = fs::metadata(dev).map_err(|x| format!("{dev}: {x}"))?;
    let imgmd = fs::metadata(image).map_err(|x| format!("{image}: {x}"))?;
    if !imgmd.is_file() { return Err(format!("{image} is not a regular file")); }
    let isblk = md.file_type().is_block_device();
    if !isblk && !(o.allow_file && md.is_file()) { return Err(format!("{dev} is not a block device (--allow-file permits a regular file, for tests)")); }
    let mut size = md.len();
    if isblk {
        let name = dev.strip_prefix("/dev/").ok_or("device must be under /dev")?.to_string();
        let disk = disks().into_iter().find(|d| d.name == name).ok_or(format!("{name} is a partition or not a whole disk; give the whole disk (e.g. /dev/sdb, /dev/mmcblk0)"))?;
        size = disk.size;
        if !disk.removable && !o.allow_fixed { return Err(format!("{name} is not removable; refusing (--allow-fixed overrides, do not use it on a system disk)")); }
        let m = mounted_on(&name, &fs::read_to_string("/proc/mounts").unwrap_or_default());
        if !m.is_empty() { return Err(format!("{name} has mounted filesystems: {}", m.join(", "))); }
        say(&format!("target {dev}: {} {}, removable={}", disk.model, human(disk.size), disk.removable));
    } else { say(&format!("target file {dev}: {}", human(size))); }

    let (_, known, compressed) = open_image(image).map_err(e)?;
    let (mut total, mut pre_hash) = (known, None);
    if compressed && !o.no_prepass {
        say("checking the compressed image before touching the device ...");
        let (h, n) = scan_image(image, prog).map_err(|x| format!("{image}: {x}"))?;
        say(&format!("image decodes cleanly: {} ({n} bytes), sha256 {h}", human(n)));
        total = Some(n); pre_hash = Some(h);
    }
    match total {
        Some(n) => { if n > size { return Err(format!("image is {} but the target is only {}", human(n), human(size))); } if n == 0 { return Err("image is empty".into()); } say(&format!("image  {image}: {} ({n} bytes)", human(n))); }
        None => say(&format!("image  {image}: compressed, size unknown (the write stops if it outgrows the device)")),
    }
    if o.dry { say("dry run: all checks passed, nothing written"); return Ok(()); }
    let name = dev.rsplit('/').next().unwrap();
    let typed = match &o.confirm {
        Some(c) => c.clone(),
        None => { print!("ALL DATA ON {dev} WILL BE LOST. Type the device name ({name}) to continue: "); io::stdout().flush().ok(); let mut s = String::new(); io::stdin().read_line(&mut s).map_err(e)?; s.trim().to_string() }
    };
    if typed != name && typed != dev { return Err("confirmation did not match; nothing written".into()); }

    let (mut img, _, _) = open_image(image).map_err(e)?;
    let mut out = OpenOptions::new().write(true).open(dev).map_err(|x| format!("{dev}: {x} (root needed?)"))?;
    let mut h = Sha256::new(); let mut buf = vec![0u8; CHUNK]; let mut done = 0u64;
    loop {
        let k = img.read(&mut buf).map_err(e)?;
        if k == 0 { break; }
        if done + k as u64 > size { return Err(format!("the decompressed image is larger than the target ({}); the device now holds a partial image", human(size))); }
        out.write_all(&buf[..k]).map_err(e)?;
        h.update(&buf[..k]);
        done += k as u64;
        prog(done, total);
    }
    out.sync_all().map_err(e)?;
    drop(out);
    let want = hex(&h.finish());
    if let Some(p) = &pre_hash { if *p != want { return Err(format!("the image decoded differently the second time (pre-check {p}, write {want}); the source file may be changing")); } }
    say("verifying: reading the medium back ...");
    let got = hash_device_prefix(dev, done, &mut |a, b| prog(a, b)).map_err(e)?;
    if want != got { return Err(format!("VERIFY FAILED: wrote sha256 {want}, read back {got}")); }
    say(&format!("wrote {done} bytes, read-back sha256 {got}: OK"));
    Ok(())
}

pub struct EspOpts { pub port: String, pub baud: u32, pub reset: esp::Reset, pub flash_mb: u32, pub reboot: bool, pub items: Vec<(u32, String)> }

pub fn esp_flash(o: &EspOpts, say: &mut dyn FnMut(&str), prog: &mut dyn FnMut(u64, Option<u64>)) -> Result<(), String> {
    let mut data = Vec::new();
    for (a, f) in &o.items { let d = fs::read(f).map_err(|x| format!("{f}: {x}"))?; if d.is_empty() { return Err(format!("{f} is empty")); } data.push((*a, f.clone(), d)); }
    let mut spans: Vec<(u32, u32)> = data.iter().map(|(a, _, d)| (*a, *a + d.len() as u32)).collect();
    spans.sort();
    for w in spans.windows(2) { if w[0].1 > w[1].0 { return Err(format!("regions overlap: {:#x}..{:#x} and {:#x}..", w[0].0, w[0].1, w[1].0)); } }
    let flash = o.flash_mb << 20;
    if let Some(s) = spans.last() { if s.1 > flash { return Err(format!("{:#x} is past the end of a {} MB flash (--flash-mb)", s.1, o.flash_mb)); } }
    let port = serial::Serial::open(&o.port, 115200).map_err(|x| format!("{}: {x}", o.port))?;
    let mut e = esp::Esp::new(port);
    say("resetting into the ROM bootloader ...");
    esp::Port::reset(&mut e.port, o.reset).map_err(|x| x.to_string())?;
    e.sync(10).map_err(|x| x.to_string())?;
    say("ROM bootloader answered");
    e.attach_and_params(flash).map_err(|x| x.to_string())?;
    if o.baud != 115200 { e.change_baud(o.baud).map_err(|x| x.to_string())?; say(&format!("baud rate {}", o.baud)); }
    let total: u64 = data.iter().map(|(_, _, d)| d.len() as u64).sum();
    let mut base = 0u64;
    for (a, f, d) in &data {
        say(&format!("writing {f} ({} bytes) at {:#x}", d.len(), a));
        e.write_flash(*a, d, &mut |done, _| prog(base + done as u64, Some(total))).map_err(|x| x.to_string())?;
        say("  flash MD5 matches");
        base += d.len() as u64;
    }
    e.finish(o.reboot).map_err(|x| x.to_string())?;
    say(if o.reboot { "done, board reset" } else { "done" });
    Ok(())
}

pub fn parse_addr(s: &str) -> Option<u32> { s.strip_prefix("0x").map(|h| u32::from_str_radix(h, 16).ok()).unwrap_or_else(|| s.parse().ok()) }

fn cli_progress() -> impl FnMut(u64, Option<u64>) {
    let mut last = u64::MAX;
    move |d, t| { let p = t.map(|t| d * 100 / t.max(1)).unwrap_or(d >> 24); if p != last { match t { Some(_) => eprint!("\r{p}%  "), None => eprint!("\r{} MiB  ", d >> 20) }; last = p; } }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let flag = |n: &str| a.iter().any(|x| x == n);
    let val = |n: &str| a.iter().position(|x| x == n).and_then(|i| a.get(i + 1)).cloned();
    let valued = ["--confirm", "--port", "--baud", "--reset", "--flash-mb"];
    let pos: Vec<&String> = { let mut v = Vec::new(); let mut skip = false; for x in a.iter().skip(1) { if skip { skip = false; continue; } if valued.contains(&x.as_str()) { skip = true; continue; } if !x.starts_with("--") { v.push(x); } } v };
    let mut say = |s: &str| println!("{s}");
    let code = match a.first().map(String::as_str) {
        Some("cat") if a.len() == 2 => match open_image(&a[1]) { Ok((mut r, _, _)) => { let mut o = io::stdout().lock(); match io::copy(&mut r, &mut o) { Ok(_) => 0, Err(x) => { eprintln!("error: {x}"); 1 } } } Err(x) => { eprintln!("error: {x}"); 1 } },
        Some("list") => { for d in disks() { println!("/dev/{:<10} {:>10}  removable={} {}", d.name, human(d.size), d.removable as u8, d.model); } 0 }
        Some("write") if pos.len() == 2 => {
            let o = WriteOpts { dry: flag("--dry-run"), confirm: val("--confirm"), allow_file: flag("--allow-file"), allow_fixed: flag("--allow-fixed"), no_prepass: flag("--no-prepass") };
            let r = write_image(pos[0], pos[1], &o, &mut say, &mut cli_progress()); eprintln!();
            match r { Ok(()) => 0, Err(m) => { eprintln!("error: {m}"); 1 } }
        }
        Some("verify") if pos.len() == 2 => match verify(pos[0], pos[1], &mut say, &mut cli_progress()) { Ok(true) => { println!("MATCH"); 0 } Ok(false) => { println!("MISMATCH"); 2 } Err(x) => { eprintln!("error: {x}"); 1 } },
        Some("esp") if pos.len() >= 2 && pos.len() % 2 == 0 && val("--port").is_some() => {
            let mut items = Vec::new();
            for c in pos.chunks(2) { match parse_addr(c[0]) { Some(ad) => items.push((ad, c[1].clone())), None => { eprintln!("error: bad address {}", c[0]); std::process::exit(64); } } }
            let reset = match val("--reset").as_deref() { None | Some("classic") => esp::Reset::Classic, Some("usbjtag") => esp::Reset::UsbJtag, Some("none") => esp::Reset::None, Some(x) => { eprintln!("error: unknown reset mode {x}"); std::process::exit(64) } };
            let o = EspOpts { port: val("--port").unwrap(), baud: val("--baud").and_then(|b| b.parse().ok()).unwrap_or(115200), reset, flash_mb: val("--flash-mb").and_then(|b| b.parse().ok()).unwrap_or(16), reboot: !flag("--no-reboot"), items };
            let r = esp_flash(&o, &mut say, &mut cli_progress()); eprintln!();
            match r { Ok(()) => 0, Err(m) => { eprintln!("error: {m}"); 1 } }
        }
        Some("serve") => { web::serve(val("--port").and_then(|p| p.parse().ok()).unwrap_or(0), flag("--allow-file")); 0 }
        _ => { eprintln!("usage:\n  pomelo-flash list\n  pomelo-flash write <image[.gz|.xz]> <device> [--dry-run] [--confirm <name>] [--allow-file] [--allow-fixed] [--no-prepass]\n  pomelo-flash verify <image[.gz|.xz]> <device>\n  pomelo-flash esp --port <tty> [--baud N] [--reset classic|usbjtag|none] [--flash-mb N] [--no-reboot] <addr> <file> ...\n  pomelo-flash serve [--port N]\n  pomelo-flash cat <image[.gz|.xz]>"); 64 }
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
    #[test] fn addresses() { assert_eq!(parse_addr("0x2000"), Some(0x2000)); assert_eq!(parse_addr("65536"), Some(65536)); assert_eq!(parse_addr("zz"), None); }
}
