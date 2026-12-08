// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! mkfs.pomelofs: make a PomeloFS on a block device or an image file.
//!
//!   mkfs.pomelofs [-L label] [-f] [-q] <device>
//!
//! Works on the device itself (not through memory), so it runs the same inside
//! Pomelo (`/dev/vda`, `/dev/nvme0n1`, `/dev/sda`) and on a development machine
//! (image files).  Refuses a device that is mounted or already holds a file
//! system, unless `-f` is given.  Mount it with
//!   mount -t pomelofs [-o subvol=NAME,passphrase=TEXT] <device> <dir>
use pomelofs::disk::{BS, BlockIo};
use pomelofs::error::{Error, Result};
use pomelofs::fs::{Fs, Rng};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;

struct SysRng(File);
impl Rng for SysRng {
    fn fill(&mut self, buf: &mut [u8]) {
        self.0.read_exact(buf).expect("/dev/urandom");
    }
}

/// A device or image file as the engine's block interface.
struct FileDisk {
    f: File,
    blocks: u64,
}

impl BlockIo for FileDisk {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn read(&mut self, block: u64, buf: &mut [u8]) -> Result<()> {
        if buf.len() % BS != 0 || block + (buf.len() / BS) as u64 > self.blocks {
            return Err(Error::Invalid);
        }
        self.f.read_exact_at(buf, block * BS as u64).map_err(|_| Error::Io)
    }
    fn write(&mut self, block: u64, buf: &[u8]) -> Result<()> {
        if buf.len() % BS != 0 || block + (buf.len() / BS) as u64 > self.blocks {
            return Err(Error::Invalid);
        }
        self.f.write_all_at(buf, block * BS as u64).map_err(|_| Error::Io)
    }
    fn flush(&mut self) -> Result<()> {
        self.f.sync_all().map_err(|_| Error::Io)
    }
}

fn die(msg: &str) -> ! {
    eprintln!("mkfs.pomelofs: {msg}");
    std::process::exit(1)
}

/// What the first sectors say is already there, if anything we know.
fn existing_signature(f: &File) -> Option<&'static str> {
    let mut head = [0u8; 4096];
    if f.read_exact_at(&mut head, 0).is_err() {
        return None;
    }
    if &head[..8] == b"POMELOFS" {
        return Some("PomeloFS");
    }
    let mut blk1 = [0u8; 8];
    if f.read_exact_at(&mut blk1, BS as u64).is_ok() && &blk1 == b"POMELOFS" {
        return Some("PomeloFS");
    }
    if head[1080] == 0x53 && head[1081] == 0xEF {
        return Some("ext2/3/4");
    }
    if &head[510..512] == [0x55, 0xAA] && (&head[82..90] == b"FAT32   " || &head[54..59] == b"FAT12" || &head[54..59] == b"FAT16") {
        return Some("FAT");
    }
    None
}

fn is_mounted(path: &str) -> bool {
    let want = std::fs::canonicalize(path).ok();
    let Ok(m) = std::fs::read_to_string("/proc/mounts") else { return false };
    m.lines().filter_map(|l| l.split_whitespace().next()).any(|src| {
        src == path || (want.is_some() && std::fs::canonicalize(src).ok() == want)
    })
}

fn main() {
    let mut label = String::from("pomelofs");
    let mut force = false;
    let mut quiet = false;
    let mut dev: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-L" => label = args.next().unwrap_or_else(|| die("-L needs a label")),
            "-f" => force = true,
            "-q" => quiet = true,
            "-h" | "--help" => {
                println!("usage: mkfs.pomelofs [-L label] [-f] [-q] <device>");
                return;
            }
            s if s.starts_with('-') => die(&format!("unknown option {s}")),
            _ => {
                if dev.replace(a).is_some() {
                    die("more than one device given");
                }
            }
        }
    }
    let dev = dev.unwrap_or_else(|| die("usage: mkfs.pomelofs [-L label] [-f] [-q] <device>"));
    if label.len() > 31 {
        die("label is longer than 31 bytes");
    }
    if is_mounted(&dev) {
        die(&format!("{dev} is mounted"));
    }
    let mut f = OpenOptions::new().read(true).write(true).open(&dev).unwrap_or_else(|e| die(&format!("{dev}: {e}")));
    if !force {
        if let Some(what) = existing_signature(&f) {
            die(&format!("{dev} already holds a {what} file system (use -f to overwrite)"));
        }
    }
    let size = f.seek(SeekFrom::End(0)).unwrap_or_else(|e| die(&format!("{dev}: cannot get size: {e}")));
    let blocks = size / BS as u64;
    let disk = FileDisk { f, blocks };
    let rng: Box<dyn Rng> = Box::new(SysRng(File::open("/dev/urandom").unwrap_or_else(|e| die(&format!("/dev/urandom: {e}")))));
    // Clear old signatures first so a failed format cannot leave the old file
    // system half-recognisable next to a half-written new one.
    let mut disk = disk;
    let zero = [0u8; 2 * BS];
    if disk.blocks() >= 2 {
        if disk.write(0, &zero).is_err() {
            die("cannot write to the device");
        }
    }
    match Fs::mkfs(disk, &label, rng) {
        Ok(mut d) => {
            if d.flush().is_err() {
                die("cannot flush the device");
            }
            if !quiet {
                println!("mkfs.pomelofs: {dev}: {} blocks of {BS} bytes ({} MiB), label \"{label}\"", blocks, blocks * BS as u64 >> 20);
            }
        }
        Err(Error::Invalid) => die(&format!("{dev} is too small ({} blocks)", blocks)),
        Err(e) => die(&format!("{dev}: {e:?}")),
    }
}
