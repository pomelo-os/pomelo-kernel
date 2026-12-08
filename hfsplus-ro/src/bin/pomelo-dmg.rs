// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! `pomelo-dmg`: look into and install from macOS disk images (.dmg), without mounting anything.
//!
//!   pomelo-dmg info    IMAGE                   chunk types, partitions, volumes
//!   pomelo-dmg unpack  IMAGE OUT [N]           write the N-th volume (default 0) as a raw volume file (mountable with
//!                                              `mount -t hfsplus` / `-t apfs` once it is on a block device)
//!   pomelo-dmg ls      IMAGE [PATH] [-v N]     list a directory of the volume
//!   pomelo-dmg install IMAGE TARGET_DIR [-v N] [--with-macho] [--strict]
//!
//! `install` extracts the files of the volume (.app bundles included) below TARGET_DIR.  macOS programs are Mach-O
//! executables and cannot run on Pomelo: by default Mach-O files are NOT extracted (only data and cross-platform
//! content is) and every bundle gets a report line saying what it is and what is missing to run it.  Exit status:
//! 0 done, 1 error, 3 (with --strict) done but some bundle cannot run here.
use hfsplus_ro::udif::{self, Udif, VolKind, Window};
use hfsplus_ro::{apfs, hfs, Error, ReadAt};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::exit;

struct FileDev(fs::File);
impl ReadAt for FileDev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        use std::os::unix::fs::FileExt;
        self.0.read_exact_at(buf, off).map_err(|_| ())
    }
}

fn die(msg: &str) -> ! {
    eprintln!("pomelo-dmg: {msg}");
    exit(1)
}

fn err(what: &str, e: Error) -> ! {
    die(&format!("{what}: {}", e.why()))
}

// ---- a uniform view of the two file systems ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum K {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Clone)]
struct Ent {
    name: String,
    id: u64,
    kind: K,
    mode: u32,
    nlink: u32,
    h: Handle,
}

#[derive(Clone)]
enum Handle {
    Hfs(hfs::Stat),
    Apfs(apfs::Stat),
}

trait Fs {
    fn label(&self) -> String;
    fn kind_name(&self) -> &'static str;
    fn list(&self, dir: u64) -> Result<Vec<Ent>, Error>;
    /// Opened file: size and a reader.
    fn read_all(&self, e: &Ent, sink: &mut dyn FnMut(&[u8]) -> std::io::Result<()>) -> Result<u64, Error>;
    fn readlink(&self, e: &Ent) -> Result<String, Error>;
}

fn hk(k: hfs::Kind) -> K {
    match k {
        hfs::Kind::File => K::File,
        hfs::Kind::Dir => K::Dir,
        hfs::Kind::Symlink => K::Symlink,
        hfs::Kind::Special => K::Other,
    }
}

struct HfsFs<R: ReadAt>(hfs::Volume<R>);
impl<R: ReadAt> Fs for HfsFs<R> {
    fn label(&self) -> String {
        self.0.label().to_string()
    }
    fn kind_name(&self) -> &'static str {
        if self.0.is_hfsx() { "HFSX" } else { "HFS+" }
    }
    fn list(&self, dir: u64) -> Result<Vec<Ent>, Error> {
        let mut v = Vec::new();
        self.0.read_dir(dir as u32, &mut |e| {
            v.push(Ent { name: e.name.clone(), id: e.stat.id as u64, kind: hk(e.stat.kind), mode: e.stat.mode, nlink: e.stat.nlink, h: Handle::Hfs(e.stat.clone()) });
            true
        })?;
        Ok(v)
    }
    fn read_all(&self, e: &Ent, sink: &mut dyn FnMut(&[u8]) -> std::io::Result<()>) -> Result<u64, Error> {
        let Handle::Hfs(st) = &e.h else { return Err(Error::Corrupt) };
        let f = self.0.open_file(st)?;
        let mut off = 0u64;
        let mut buf = vec![0u8; 1 << 20];
        while off < f.size() {
            let n = self.0.read_file(&f, off, &mut buf)?;
            if n == 0 {
                return Err(Error::Corrupt);
            }
            sink(&buf[..n]).map_err(|_| Error::Io)?;
            off += n as u64;
        }
        Ok(off)
    }
    fn readlink(&self, e: &Ent) -> Result<String, Error> {
        let Handle::Hfs(st) = &e.h else { return Err(Error::Corrupt) };
        self.0.readlink(st)
    }
}

struct ApfsFs<R: ReadAt>(apfs::Volume<R>);
impl<R: ReadAt> Fs for ApfsFs<R> {
    fn label(&self) -> String {
        self.0.name().to_string()
    }
    fn kind_name(&self) -> &'static str {
        "APFS"
    }
    fn list(&self, dir: u64) -> Result<Vec<Ent>, Error> {
        let mut v = Vec::new();
        self.0.read_dir(dir, &mut |e| {
            let k = match e.stat.kind {
                apfs::Kind::File => K::File,
                apfs::Kind::Dir => K::Dir,
                apfs::Kind::Symlink => K::Symlink,
                apfs::Kind::Special => K::Other,
            };
            v.push(Ent { name: e.name.clone(), id: e.stat.id, kind: k, mode: e.stat.mode, nlink: e.stat.nlink, h: Handle::Apfs(e.stat.clone()) });
            true
        })?;
        Ok(v)
    }
    fn read_all(&self, e: &Ent, sink: &mut dyn FnMut(&[u8]) -> std::io::Result<()>) -> Result<u64, Error> {
        let Handle::Apfs(st) = &e.h else { return Err(Error::Corrupt) };
        let f = self.0.open_file(st)?;
        let mut off = 0u64;
        let mut buf = vec![0u8; 1 << 20];
        while off < f.size() {
            let n = self.0.read_file(&f, off, &mut buf)?;
            if n == 0 {
                return Err(Error::Corrupt);
            }
            sink(&buf[..n]).map_err(|_| Error::Io)?;
            off += n as u64;
        }
        Ok(off)
    }
    fn readlink(&self, e: &Ent) -> Result<String, Error> {
        let Handle::Apfs(st) = &e.h else { return Err(Error::Corrupt) };
        self.0.readlink(st)
    }
}

// ---- opening --------------------------------------------------------------------------------------------------

enum Source {
    Dmg(Udif<FileDev>),
    Raw(FileDev, u64),
}

fn open_source(path: &str) -> Source {
    let f = fs::File::open(path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    let len = f.metadata().unwrap_or_else(|e| die(&format!("{path}: {e}"))).len();
    match Udif::open(FileDev(f), len) {
        Ok(u) => Source::Dmg(u),
        Err(Error::NotUdif) => {
            let f = fs::File::open(path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
            Source::Raw(FileDev(f), len)
        }
        Err(e) => err(path, e),
    }
}

/// (start, len, kind, name) of the volumes of the source.
fn volumes(src: &Source) -> Vec<(u64, u64, VolKind, String)> {
    match src {
        Source::Dmg(u) => udif::find_volumes(u),
        Source::Raw(d, len) => {
            let mut head = [0u8; 4096];
            if *len >= 4096 && d.read_at(0, &mut head).is_ok() {
                if &head[1024..1026] == b"H+" || &head[1024..1026] == b"HX" {
                    return vec![(0, *len, VolKind::HfsPlus, "raw volume".into())];
                }
                if &head[32..36] == b"NXSB" {
                    return vec![(0, *len, VolKind::Apfs, "raw container".into())];
                }
            }
            Vec::new()
        }
    }
}

fn with_fs<T>(src: &Source, vols: &[(u64, u64, VolKind, String)], n: usize, apfs_vol: Option<usize>, f: &mut dyn FnMut(&dyn Fs) -> T) -> T {
    let Some((start, len, kind, _)) = vols.get(n) else { die(&format!("no volume number {n} (the image has {})", vols.len())) };
    fn run<R: ReadAt, T>(dev: R, len: u64, kind: VolKind, apfs_vol: Option<usize>, f: &mut dyn FnMut(&dyn Fs) -> T) -> T {
        match kind {
            VolKind::HfsPlus => {
                let v = hfs::Volume::open(dev, len).unwrap_or_else(|e| err("HFS+ volume", e));
                f(&HfsFs(v))
            }
            VolKind::Apfs => {
                let c = apfs::Container::open(dev, len).unwrap_or_else(|e| err("APFS container", e));
                let idx = apfs_vol.or_else(|| c.default_volume()).unwrap_or_else(|| die("the APFS container holds no volume"));
                let v = c.open_volume(idx).unwrap_or_else(|e| err("APFS volume", e));
                f(&ApfsFs(v))
            }
        }
    }
    match src {
        Source::Dmg(u) => run(Window { dev: u, start: *start, len: *len }, *len, *kind, apfs_vol, f),
        Source::Raw(d, _) => run(Window { dev: d, start: *start, len: *len }, *len, *kind, apfs_vol, f),
    }
}

fn chunk_name(k: u32) -> &'static str {
    match k {
        udif::CHUNK_ZERO => "zero fill",
        udif::CHUNK_RAW => "raw",
        udif::CHUNK_IGNORE => "ignore",
        udif::CHUNK_ADC => "ADC",
        udif::CHUNK_ZLIB => "zlib",
        udif::CHUNK_BZIP2 => "bzip2",
        udif::CHUNK_LZFSE => "LZFSE",
        udif::CHUNK_LZMA => "LZMA (xz/LZMA2, LZMA alone)",
        _ => "unknown",
    }
}

// ---- plist ------------------------------------------------------------------------------------------------------

/// Value of a string key of a top-level dictionary in an XML or binary (`bplist00`) property list.
fn plist_string(data: &[u8], key: &str) -> Option<String> {
    if data.starts_with(b"bplist00") {
        return bplist_string(data, key);
    }
    let text = String::from_utf8_lossy(data);
    let k = format!("<key>{key}</key>");
    let i = text.find(&k)? + k.len();
    let rest = &text[i..];
    let s = rest.find("<string>")? + 8;
    let e = rest[s..].find("</string>")?;
    // the value must follow the key directly (only whitespace between)
    if !rest[..s - 8].trim().is_empty() {
        return None;
    }
    Some(rest[s..s + e].to_string())
}

fn bplist_string(d: &[u8], key: &str) -> Option<String> {
    if d.len() < 40 {
        return None;
    }
    let t = &d[d.len() - 32..];
    let (osz, rsz) = (t[6] as usize, t[7] as usize);
    let n = u64::from_be_bytes(t[8..16].try_into().ok()?) as usize;
    let top = u64::from_be_bytes(t[16..24].try_into().ok()?) as usize;
    let tab = u64::from_be_bytes(t[24..32].try_into().ok()?) as usize;
    if osz == 0 || osz > 8 || rsz == 0 || rsz > 8 || n == 0 || n > 1 << 20 || top >= n || tab.checked_add(n.checked_mul(osz)?)? > d.len() {
        return None;
    }
    let be = |o: usize, sz: usize| -> Option<usize> { d.get(o..o + sz).map(|b| b.iter().fold(0usize, |a, &x| (a << 8) | x as usize)) };
    let off = |i: usize| -> Option<usize> { if i < n { be(tab + i * osz, osz) } else { None } };
    // object header: marker byte + length (inline nibble or an int object)
    let hdr = |o: usize| -> Option<(u8, usize, usize)> {
        let m = *d.get(o)?;
        let (ty, nib) = (m >> 4, (m & 0xf) as usize);
        if nib != 0xf {
            return Some((ty, nib, o + 1));
        }
        let im = *d.get(o + 1)?;
        let sz = 1usize << (im & 0xf);
        if im >> 4 != 1 || sz > 8 {
            return None;
        }
        Some((ty, be(o + 2, sz)?, o + 2 + sz))
    };
    let string = |i: usize| -> Option<String> {
        let (ty, len, p) = hdr(off(i)?)?;
        match ty {
            5 => Some(String::from_utf8_lossy(d.get(p..p.checked_add(len)?)?).into_owned()),
            6 => {
                let b = d.get(p..p.checked_add(len.checked_mul(2)?)?)?;
                Some(String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>()))
            }
            _ => None,
        }
    };
    let (ty, cnt, p) = hdr(off(top)?)?;
    if ty != 0xd || cnt > 4096 {
        return None;
    }
    for i in 0..cnt {
        let kref = be(p + i * rsz, rsz)?;
        if string(kref)? == key {
            let vref = be(p + (cnt + i) * rsz, rsz)?;
            return string(vref);
        }
    }
    None
}

// ---- Mach-O and friends -------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq, Clone)]
enum Magic {
    MachO(String),
    Script(String),
    Elf,
    Class,
    Other,
}

fn cpu_name(t: u32) -> String {
    match t & 0xff {
        7 => "x86".into(),
        12 => "arm".into(),
        18 => "ppc".into(),
        _ => format!("cpu {t:#x}"),
    }
    .replace("x86", if t & 0x0100_0000 != 0 { "x86_64" } else { "i386" })
    .replace("arm", if t & 0x0100_0000 != 0 { "arm64" } else { "arm" })
}

fn classify(head: &[u8]) -> Magic {
    if head.len() >= 4 {
        let be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let le = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        match be {
            0xfeed_face | 0xfeed_facf => {
                let cpu = if head.len() >= 8 { u32::from_be_bytes([head[4], head[5], head[6], head[7]]) } else { 0 };
                return Magic::MachO(cpu_name(cpu));
            }
            0xcafe_babe | 0xcafe_babf => {
                let n = if head.len() >= 8 { u32::from_be_bytes([head[4], head[5], head[6], head[7]]) } else { 99 };
                if (1..=30).contains(&n) {
                    let mut arch = Vec::new();
                    for i in 0..n as usize {
                        let o = 8 + i * if be == 0xcafe_babe { 20 } else { 32 };
                        if let Some(b) = head.get(o..o + 4) {
                            arch.push(cpu_name(u32::from_be_bytes([b[0], b[1], b[2], b[3]])));
                        }
                    }
                    return Magic::MachO(if arch.is_empty() { "universal".into() } else { arch.join("+") });
                }
                return Magic::Class; // a Java class file has the same first four bytes
            }
            _ => {}
        }
        if le == 0xfeed_face || le == 0xfeed_facf {
            let cpu = if head.len() >= 8 { u32::from_le_bytes([head[4], head[5], head[6], head[7]]) } else { 0 };
            return Magic::MachO(cpu_name(cpu));
        }
        if &head[..4] == b"\x7fELF" {
            return Magic::Elf;
        }
    }
    if head.starts_with(b"#!") {
        let line = head.split(|&b| b == b'\n').next().unwrap_or(&[]);
        return Magic::Script(String::from_utf8_lossy(&line[2..]).trim().to_string());
    }
    Magic::Other
}

// ---- install ----------------------------------------------------------------------------------------------------

struct Opts {
    with_macho: bool,
    strict: bool,
}

#[derive(Default)]
struct Report {
    files: u64,
    dirs: u64,
    links: u64,
    bytes: u64,
    macho_skipped: Vec<String>,
    problems: Vec<String>,
    not_runnable: u32,
}

fn safe_name(n: &str) -> bool {
    !n.is_empty() && n != "." && n != ".." && !n.contains('/') && !n.contains('\0')
}

struct Installer<'a> {
    fs: &'a dyn Fs,
    opts: &'a Opts,
    rep: Report,
    linked: HashMap<u64, PathBuf>,
}

impl Installer<'_> {
    fn read_head(&self, e: &Ent) -> Vec<u8> {
        let mut head = Vec::new();
        let _ = self.fs.read_all(e, &mut |b| {
            if head.len() < 4096 {
                let n = (4096 - head.len()).min(b.len());
                head.extend_from_slice(&b[..n]);
            }
            // stop early: returning an error aborts the read (reported as Io, which we ignore here)
            if head.len() >= 4096 { Err(std::io::Error::other("enough")) } else { Ok(()) }
        });
        head
    }

    fn walk(&mut self, dir: u64, dest: &Path, depth: usize) {
        if depth > 64 {
            self.rep.problems.push(format!("{}: nested deeper than 64 levels, not extracted", dest.display()));
            return;
        }
        let ents = match self.fs.list(dir) {
            Ok(v) => v,
            Err(e) => {
                self.rep.problems.push(format!("{}: cannot list: {}", dest.display(), e.why()));
                return;
            }
        };
        for e in ents {
            if !safe_name(&e.name) {
                self.rep.problems.push(format!("{}/{}: unusable name, skipped", dest.display(), e.name.escape_debug()));
                continue;
            }
            let path = dest.join(&e.name);
            match e.kind {
                K::Dir => {
                    if let Err(er) = fs::create_dir(&path) {
                        if er.kind() != std::io::ErrorKind::AlreadyExists || fs::symlink_metadata(&path).map(|m| !m.is_dir()).unwrap_or(true) {
                            self.rep.problems.push(format!("{}: {er}", path.display()));
                            continue;
                        }
                    }
                    self.rep.dirs += 1;
                    self.walk(e.id, &path, depth + 1);
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode((e.mode & 0o777) | 0o700));
                }
                K::Symlink => match self.fs.readlink(&e) {
                    Ok(t) => match std::os::unix::fs::symlink(&t, &path) {
                        Ok(()) => self.rep.links += 1,
                        Err(er) => self.rep.problems.push(format!("{}: {er}", path.display())),
                    },
                    Err(er) => self.rep.problems.push(format!("{}: {}", path.display(), er.why())),
                },
                K::Other => self.rep.problems.push(format!("{}: device/fifo/socket not created", path.display())),
                K::File => self.extract_file(&e, &path),
            }
        }
    }

    fn extract_file(&mut self, e: &Ent, path: &Path) {
        if e.nlink > 1 {
            if let Some(first) = self.linked.get(&e.id) {
                match fs::hard_link(first, path) {
                    Ok(()) => {
                        self.rep.links += 1;
                        return;
                    }
                    Err(er) => self.rep.problems.push(format!("{}: hard link: {er}; copying instead", path.display())),
                }
            }
        }
        let head = self.read_head(e);
        if let Magic::MachO(arch) = classify(&head) {
            if !self.opts.with_macho {
                self.rep.macho_skipped.push(format!("{} ({arch})", path.display()));
                return;
            }
        }
        let mut out = match fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
            Ok(f) => f,
            Err(er) => {
                self.rep.problems.push(format!("{}: {er}", path.display()));
                return;
            }
        };
        let r = self.fs.read_all(e, &mut |b| out.write_all(b));
        match r {
            Ok(n) => {
                self.rep.files += 1;
                self.rep.bytes += n;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(e.mode & 0o777));
                if e.nlink > 1 {
                    self.linked.insert(e.id, path.to_path_buf());
                }
            }
            Err(er) => {
                self.rep.problems.push(format!("{}: {}", path.display(), er.why()));
                drop(out);
                let _ = fs::remove_file(path);
            }
        }
    }

    fn find(&self, dir: u64, name: &str) -> Option<Ent> {
        self.fs.list(dir).ok()?.into_iter().find(|e| e.name == name)
    }


    fn slurp(&self, e: &Ent, max: usize) -> Vec<u8> {
        let mut v = Vec::new();
        let _ = self.fs.read_all(e, &mut |b| {
            if v.len() < max {
                v.extend_from_slice(&b[..b.len().min(max - v.len())]);
            }
            if v.len() >= max { Err(std::io::Error::other("enough")) } else { Ok(()) }
        });
        v
    }

    /// Analyse one `.app` bundle and print what it is and what it needs.
    fn bundle(&mut self, app: &Ent) {
        let name = &app.name;
        let contents = self.find(app.id, "Contents");
        let Some(contents) = contents.filter(|c| c.kind == K::Dir) else {
            println!("dmg-install: {name}: not a macOS bundle (no Contents/); extracted as plain files");
            return;
        };
        let macos = self.find(contents.id, "MacOS").filter(|c| c.kind == K::Dir);
        let exe_name = self.find(contents.id, "Info.plist").and_then(|p| plist_string(&self.slurp(&p, 1 << 20), "CFBundleExecutable")).or_else(|| {
            let m = macos.as_ref()?;
            let v = self.fs.list(m.id).ok()?;
            if v.len() == 1 { Some(v[0].name.clone()) } else { None }
        });
        let exe = match (&macos, &exe_name) {
            (Some(m), Some(n)) => self.find(m.id, n).filter(|e| e.kind == K::File),
            _ => None,
        };
        let magic = exe.as_ref().map(|e| classify(&self.read_head(e)));
        let frameworks = self.find(contents.id, "Frameworks").filter(|c| c.kind == K::Dir);
        let electron = frameworks.as_ref().is_some_and(|f| self.find(f.id, "Electron Framework.framework").is_some());
        let res = self.find(contents.id, "Resources").filter(|c| c.kind == K::Dir);
        let asar = res.as_ref().is_some_and(|r| self.find(r.id, "app.asar").is_some() || self.find(r.id, "app").is_some());
        let java = self.find(contents.id, "Java").is_some() || self.find(contents.id, "PlugIns").is_some_and(|p| self.fs.list(p.id).map(|l| l.iter().any(|e| e.name.ends_with(".jre") || e.name.ends_with(".jdk"))).unwrap_or(false));
        let python = res.as_ref().is_some_and(|r| self.fs.list(r.id).map(|l| l.iter().any(|e| e.name.ends_with(".py") || e.name == "lib")).unwrap_or(false))
            && res.as_ref().is_some_and(|r| self.fs.list(r.id).map(|l| l.iter().any(|e| e.name.ends_with(".py"))).unwrap_or(false));
        let who = exe_name.clone().unwrap_or_else(|| "?".into());
        match magic {
            Some(Magic::MachO(arch)) => {
                self.rep.not_runnable += 1;
                println!("dmg-install: {name}: main executable Contents/MacOS/{who} is a macOS Mach-O program ({arch}).");
                println!("dmg-install:   NOT RUNNABLE on Pomelo: native macOS programs need macOS (the Mach-O format, the Darwin system calls and Apple's frameworks); Pomelo runs Linux ELF programs and Windows PE programs.");
                if electron {
                    println!("dmg-install:   it is an Electron app (Contents/Frameworks/Electron Framework.framework). Only its JavaScript/HTML/resources are cross-platform{}.", if asar { " (app.asar/app found, extracted)" } else { "; no app.asar/app directory was found" });
                    println!("dmg-install:   missing to run it here: a Linux build of Electron (the same version) and the Linux native modules of the app; neither is part of the image and neither is installed. The Electron Framework and the Helper apps are Mach-O and were not extracted.");
                } else if java {
                    println!("dmg-install:   it bundles Java content (Contents/Java or a bundled JRE). The .jar files are cross-platform and were extracted; missing: a Java runtime for Linux (the bundled JRE is Mach-O and was not extracted), and the JavaAppLauncher stub cannot start it.");
                } else if python {
                    println!("dmg-install:   it contains Python scripts (Contents/Resources/*.py); they were extracted. Missing: the python interpreter and the libraries the app imports (the bundled interpreter is Mach-O).");
                } else {
                    println!("dmg-install:   only its data (Contents/Resources: images, documents, localisations) is installed; the program itself is not.");
                }
            }
            Some(Magic::Script(interp)) => {
                println!("dmg-install: {name}: main executable Contents/MacOS/{who} is a script (#!{interp}); it was extracted. It runs on Pomelo only if that interpreter exists and the script does not call macOS-only tools (open, osascript, defaults ...).");
                if java || python || electron {
                    self.rep.not_runnable += 1;
                }
            }
            Some(Magic::Class) | Some(Magic::Other) | Some(Magic::Elf) => {
                println!("dmg-install: {name}: main executable Contents/MacOS/{who} is not Mach-O (unknown kind); extracted as is. Whether it runs is not checked.");
            }
            None => {
                println!("dmg-install: {name}: no main executable found (CFBundleExecutable {}); it is a resource-only bundle or its Info.plist could not be read.", exe_name.as_deref().unwrap_or("missing"));
            }
        }
    }
}

fn install(fsys: &dyn Fs, target: &Path, opts: &Opts) -> i32 {
    if let Err(e) = fs::create_dir_all(target) {
        die(&format!("{}: {e}", target.display()));
    }
    let mut ins = Installer { fs: fsys, opts, rep: Report::default(), linked: HashMap::new() };
    println!("dmg-install: volume \"{}\" ({})", fsys.label(), fsys.kind_name());
    let root = 2; // the root directory is id 2 on HFS+ and on APFS
    if let Ok(top) = fsys.list(root) {
        for e in top.iter().filter(|e| e.kind == K::Dir && e.name.ends_with(".app")) {
            ins.bundle(e);
        }
        for e in top.iter().filter(|e| e.name.ends_with(".pkg") || e.name.ends_with(".mpkg")) {
            println!("dmg-install: {}: a macOS installer package (xar archive): it is extracted as a file but not unpacked or run; its payload is mostly Mach-O.", e.name);
        }
    }
    ins.walk(root, target, 0);
    let r = &ins.rep;
    println!("dmg-install: extracted {} files, {} directories, {} links, {} bytes into {}", r.files, r.dirs, r.links, r.bytes, target.display());
    if !r.macho_skipped.is_empty() {
        println!("dmg-install: {} Mach-O file(s) NOT extracted (macOS programs/libraries cannot run on Pomelo; use --with-macho to copy them anyway):", r.macho_skipped.len());
        for m in r.macho_skipped.iter().take(20) {
            println!("dmg-install:   {m}");
        }
        if r.macho_skipped.len() > 20 {
            println!("dmg-install:   ... and {} more", r.macho_skipped.len() - 20);
        }
    }
    for p in r.problems.iter().take(50) {
        println!("dmg-install: warning: {p}");
    }
    if r.problems.len() > 50 {
        println!("dmg-install: warning: ... and {} more", r.problems.len() - 50);
    }
    if opts.strict && r.not_runnable > 0 {
        return 3;
    }
    0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut pos: Vec<&str> = Vec::new();
    let (mut vol_n, mut apfs_vol) = (0usize, None);
    let mut opts = Opts { with_macho: false, strict: false };
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--with-macho" => opts.with_macho = true,
            "--strict" => opts.strict = true,
            "-v" => vol_n = it.next().and_then(|s| s.parse().ok()).unwrap_or_else(|| die("-v needs a number")),
            "--apfs-volume" => apfs_vol = Some(it.next().and_then(|s| s.parse().ok()).unwrap_or_else(|| die("--apfs-volume needs a number"))),
            s => pos.push(s),
        }
    }
    let usage = || die("usage: pomelo-dmg info|unpack|ls|install IMAGE ... (see the header of the source or docs/DMG.md)");
    let Some(&cmd) = pos.first() else { usage() };
    let Some(&image) = pos.get(1) else { usage() };
    let src = open_source(image);
    let vols = volumes(&src);
    match cmd {
        "info" => {
            if let Source::Dmg(u) = &src {
                println!("UDIF image: {} sectors ({} bytes), {} block tables, {} chunks", u.sector_count, u.total_bytes(), u.blkx.len(), u.chunk_count());
                for b in &u.blkx {
                    println!("  partition \"{}\": sectors {}..{} ({} chunks)", b.name, b.first_sector, b.first_sector + b.sectors, b.chunks);
                }
                let kinds: Vec<&str> = u.kinds().iter().map(|&k| chunk_name(k)).collect();
                println!("chunk types: {}", kinds.join(", "));
            } else {
                println!("raw volume image");
            }
            for (i, (s, l, k, n)) in vols.iter().enumerate() {
                println!("volume {i}: {:?} at byte {s}, {l} bytes, in \"{n}\"", k);
            }
            if vols.is_empty() {
                println!("no HFS+/HFSX/APFS volume found");
            }
        }
        "unpack" => {
            let Some(&out) = pos.get(2) else { usage() };
            let n = pos.get(3).and_then(|s| s.parse().ok()).unwrap_or(vol_n);
            let Some((start, len, _, _)) = vols.get(n) else { die(&format!("no volume number {n} ({} found)", vols.len())) };
            let mut o = fs::File::create(out).unwrap_or_else(|e| die(&format!("{out}: {e}")));
            let mut buf = vec![0u8; 1 << 20];
            let mut off = 0u64;
            while off < *len {
                let n = ((*len - off) as usize).min(buf.len());
                let r = match &src {
                    Source::Dmg(u) => u.read_at(start + off, &mut buf[..n]),
                    Source::Raw(d, _) => d.read_at(start + off, &mut buf[..n]),
                };
                if r.is_err() {
                    die(&format!("cannot decode the image at byte {} (damaged, or a chunk type that is not supported: see `pomelo-dmg info`)", start + off));
                }
                o.write_all(&buf[..n]).unwrap_or_else(|e| die(&format!("{out}: {e}")));
                off += n as u64;
            }
            println!("pomelo-dmg: wrote {len} bytes of volume {n} to {out}");
        }
        "ls" => {
            let path = pos.get(2).copied().unwrap_or("/");
            with_fs(&src, &vols, vol_n, apfs_vol, &mut |f| {
                let mut id = 2u64;
                for p in path.split('/').filter(|p| !p.is_empty()) {
                    match f.list(id).unwrap_or_else(|e| err("listing", e)).into_iter().find(|e| e.name == p) {
                        Some(e) if e.kind == K::Dir => id = e.id,
                        _ => die(&format!("{path}: no such directory")),
                    }
                }
                for e in f.list(id).unwrap_or_else(|e| err("listing", e)) {
                    println!("{:?} {:o} {}", e.kind, e.mode, e.name);
                }
            });
        }
        "install" => {
            let Some(&target) = pos.get(2) else { usage() };
            let code = with_fs(&src, &vols, vol_n, apfs_vol, &mut |f| install(f, Path::new(target), &opts));
            exit(code);
        }
        _ => usage(),
    }
}
