// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Host tool: make, check and inspect PomeloFS images.
//!   pomelofs-tool mkfs <image> [label]
//!   pomelofs-tool fsck <image> [subvol-name=passphrase ...]
//!   pomelofs-tool ls <image>
//!   pomelofs-tool cp-in <image> <host-file> <name-in-root>
//!   pomelofs-tool cat <image> <name-in-root>
//!   pomelofs-tool snapshot <image> <name>
//!   pomelofs-tool subvol-create <image> <name> [passphrase]
//!   pomelofs-tool manifest <image> [subvol [passphrase]]
//!   pomelofs-tool info <image>
use pomelofs::disk::{BS, BlockIo, MemDisk};
use pomelofs::fs::{Fs, Rng, DEFAULT_SUBVOL, ROOT_INO, S_IFREG};
use std::io::Read;

struct SysRng(std::fs::File);
impl Rng for SysRng {
    fn fill(&mut self, buf: &mut [u8]) {
        self.0.read_exact(buf).expect("/dev/urandom");
    }
}

fn rng() -> Box<dyn Rng> {
    Box::new(SysRng(std::fs::File::open("/dev/urandom").unwrap()))
}

fn load(path: &str) -> MemDisk {
    let data = std::fs::read(path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    MemDisk { data, reads: 0, writes: 0 }
}

fn save(path: &str, d: MemDisk) {
    std::fs::write(path, d.data).unwrap_or_else(|e| die(&format!("{path}: {e}")));
}

fn die(msg: &str) -> ! {
    eprintln!("pomelofs-tool: {msg}");
    std::process::exit(1)
}

fn fnv(data: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in data {
        h = (h ^ *b as u64).wrapping_mul(0x100000001b3);
    }
    h
}

/// Same format the kernel test prints: D / F size hash / L target.
fn manifest(fs: &mut Fs<MemDisk>, sub: u64, dir: u64, rel: &str) {
    let mut all = Vec::new();
    let mut cookie = 0;
    loop {
        let page = fs.readdir(sub, dir, cookie, 256).unwrap_or_else(|e| die(&format!("readdir: {e:?}")));
        if page.is_empty() {
            break;
        }
        cookie = page.last().unwrap().cookie;
        all.extend(page);
    }
    all.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    for e in all {
        let path = format!("{rel}/{}", e.name);
        let st = fs.stat(sub, e.ino).unwrap();
        match e.kind {
            4 => {
                println!("MANIFEST D {path}");
                manifest(fs, sub, e.ino, &path);
            }
            10 => {
                let mut t = vec![0u8; st.size as usize];
                fs.read(sub, e.ino, 0, &mut t).unwrap();
                println!("MANIFEST L {} {path}", String::from_utf8_lossy(&t));
            }
            _ => {
                let mut data = vec![0u8; st.size as usize];
                let n = fs.read(sub, e.ino, 0, &mut data).unwrap_or_else(|e| die(&format!("read {path}: {e:?}")));
                assert_eq!(n, data.len());
                println!("MANIFEST F {} {:016x} {path}", st.size, fnv(&data));
            }
        }
    }
}

fn main() {
    pomelofs::crypto::simd::install_unguarded(); // user space owns its vector registers: AVX2 / SHA extensions when present
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let image = args.get(2).map(String::as_str).unwrap_or_else(|| die("usage: pomelofs-tool <mkfs|fsck|ls|cp-in|cat|snapshot|info> <image> ..."));
    match cmd {
        "mkfs" => {
            let len = std::fs::metadata(image).unwrap_or_else(|e| die(&format!("{image}: {e}"))).len();
            let disk = Fs::mkfs(load(image), args.get(3).map(String::as_str).unwrap_or("pomelofs"), rng()).unwrap_or_else(|e| die(&format!("mkfs failed: {e:?}")));
            save(image, disk);
            println!("{image}: {} blocks of {BS} bytes formatted", len / BS as u64);
        }
        "mkfs-strong" => {
            // Like mkfs, but unencrypted blocks are checked with SHA-256 instead of the fast 128-bit hash.
            let len = std::fs::metadata(image).unwrap_or_else(|e| die(&format!("{image}: {e}"))).len();
            let disk = Fs::mkfs_with(load(image), args.get(3).map(String::as_str).unwrap_or("pomelofs"), rng(), true).unwrap_or_else(|e| die(&format!("mkfs failed: {e:?}")));
            save(image, disk);
            println!("{image}: {} blocks of {BS} bytes formatted (SHA-256 tags)", len / BS as u64);
        }
        "fsck" => {
            let mut fs = Fs::mount(load(image), rng(), false).unwrap_or_else(|e| die(&format!("cannot mount: {e:?}")));
            for pair in &args[3..] {
                let (name, pass) = pair.split_once('=').unwrap_or_else(|| die("expected name=passphrase"));
                let id = fs.find_subvolume(name).unwrap_or_else(|e| die(&format!("{name}: {e:?}")));
                fs.unlock(id, pass.as_bytes()).unwrap_or_else(|e| die(&format!("{name}: {e:?}")));
            }
            let rep = fs.fsck().unwrap_or_else(|e| die(&format!("fsck aborted: {e:?}")));
            for e in &rep.errors {
                println!("ERROR: {e}");
            }
            for id in &rep.skipped_locked {
                println!("note: subvolume {id} is locked; its contents were not checked");
            }
            println!("{} inodes, {} blocks referenced, {} error(s)", rep.inodes, rep.blocks_referenced, rep.errors.len());
            save(image, fs.into_device());
            std::process::exit(if rep.clean() { 0 } else { 1 });
        }
        "info" => {
            let mut fs = Fs::mount(load(image), rng(), true).unwrap_or_else(|e| die(&format!("cannot mount: {e:?}")));
            let sp = fs.space();
            println!("label {:?}, generation {}, {} of {} blocks free", fs.label(), fs.generation(), sp.free, sp.total);
            for s in fs.list_subvolumes().unwrap() {
                println!("subvolume {} {:?} parent {} created at {}{}{}", s.id, s.name, s.parent, s.created_gen, if s.readonly { " read-only" } else { "" }, if s.encrypted { " encrypted" } else { "" });
            }
        }
        "ls" => {
            let mut fs = Fs::mount(load(image), rng(), true).unwrap_or_else(|e| die(&format!("cannot mount: {e:?}")));
            let mut cookie = 0;
            loop {
                let page = fs.readdir(DEFAULT_SUBVOL, ROOT_INO, cookie, 100).unwrap_or_else(|e| die(&format!("{e:?}")));
                if page.is_empty() {
                    break;
                }
                cookie = page.last().unwrap().cookie;
                for e in page {
                    let st = fs.stat(DEFAULT_SUBVOL, e.ino).unwrap();
                    println!("{:>12} {}", st.size, e.name);
                }
            }
        }
        "cp-in" => {
            let (host, name) = (&args[3], &args[4]);
            let data = std::fs::read(host).unwrap_or_else(|e| die(&format!("{host}: {e}")));
            let mut fs = Fs::mount(load(image), rng(), false).unwrap_or_else(|e| die(&format!("cannot mount: {e:?}")));
            let ino = fs.create(DEFAULT_SUBVOL, ROOT_INO, name, S_IFREG | 0o644, 0, 0).unwrap_or_else(|e| die(&format!("create: {e:?}")));
            for (i, chunk) in data.chunks(1 << 20).enumerate() {
                fs.write(DEFAULT_SUBVOL, ino, (i << 20) as u64, chunk).unwrap_or_else(|e| die(&format!("write: {e:?}")));
            }
            fs.sync().unwrap();
            save(image, fs.into_device());
        }
        "cat" => {
            let mut fs = Fs::mount(load(image), rng(), true).unwrap_or_else(|e| die(&format!("cannot mount: {e:?}")));
            let (ino, _) = fs.lookup(DEFAULT_SUBVOL, ROOT_INO, &args[3]).unwrap().unwrap_or_else(|| die("no such file"));
            let size = fs.stat(DEFAULT_SUBVOL, ino).unwrap().size as usize;
            let mut buf = vec![0u8; size];
            fs.read(DEFAULT_SUBVOL, ino, 0, &mut buf).unwrap_or_else(|e| die(&format!("read: {e:?}")));
            use std::io::Write;
            std::io::stdout().write_all(&buf).unwrap();
        }
        "manifest" => {
            // manifest <image> [subvol-name [passphrase]]
            let mut fs = Fs::mount(load(image), rng(), true).unwrap_or_else(|e| die(&format!("cannot mount: {e:?}")));
            let sub = match args.get(3) {
                Some(n) => fs.find_subvolume(n).unwrap_or_else(|e| die(&format!("{n}: {e:?}"))),
                None => DEFAULT_SUBVOL,
            };
            if let Some(p) = args.get(4) {
                fs.unlock(sub, p.as_bytes()).unwrap_or_else(|e| die(&format!("unlock: {e:?}")));
            }
            manifest(&mut fs, sub, ROOT_INO, "");
        }
        "populate" => {
            // populate <image> <host-dir>: copy a directory tree into the default subvolume
            let mut fs = Fs::mount(load(image), rng(), false).unwrap_or_else(|e| die(&format!("cannot mount: {e:?}")));
            fn copy(fs: &mut Fs<MemDisk>, dir: u64, host: &std::path::Path) {
                let mut entries: Vec<_> = std::fs::read_dir(host).unwrap().map(|e| e.unwrap()).collect();
                entries.sort_by_key(|e| e.file_name());
                for e in entries {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let meta = e.metadata().unwrap();
                    if meta.is_dir() {
                        let ino = fs.create(DEFAULT_SUBVOL, dir, &name, pomelofs::fs::S_IFDIR | 0o755, 0, 0).unwrap_or_else(|e| die(&format!("mkdir {name}: {e:?}")));
                        copy(fs, ino, &e.path());
                    } else if meta.is_file() {
                        let ino = fs.create(DEFAULT_SUBVOL, dir, &name, S_IFREG | 0o644, 0, 0).unwrap_or_else(|e| die(&format!("create {name}: {e:?}")));
                        let data = std::fs::read(e.path()).unwrap();
                        for (i, chunk) in data.chunks(1 << 20).enumerate() {
                            fs.write(DEFAULT_SUBVOL, ino, (i << 20) as u64, chunk).unwrap_or_else(|e| die(&format!("write {name}: {e:?}")));
                        }
                    }
                }
            }
            copy(&mut fs, ROOT_INO, std::path::Path::new(&args[3]));
            fs.sync().unwrap();
            save(image, fs.into_device());
        }
        "subvol-create" => {
            // subvol-create <image> <name> [passphrase]
            let mut fs = Fs::mount(load(image), rng(), false).unwrap_or_else(|e| die(&format!("cannot mount: {e:?}")));
            let id = fs.create_subvolume(&args[3], args.get(4).map(|p| p.as_bytes())).unwrap_or_else(|e| die(&format!("create: {e:?}")));
            fs.sync().unwrap();
            println!("subvolume {id} created");
            save(image, fs.into_device());
        }
        "snapshot" => {
            let mut fs = Fs::mount(load(image), rng(), false).unwrap_or_else(|e| die(&format!("cannot mount: {e:?}")));
            let id = fs.snapshot(DEFAULT_SUBVOL, &args[3], true).unwrap_or_else(|e| die(&format!("snapshot: {e:?}")));
            println!("snapshot {id} created");
            save(image, fs.into_device());
        }
        _ => die("unknown command"),
    }
}
