#![allow(dead_code)]
pub mod builder;
use iso9660_ro::{Kind, Node, ReadAt, Volume, WalkLimits};
use std::collections::BTreeMap;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn work() -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("iso9660");
    std::fs::create_dir_all(&p).unwrap();
    p
}

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// A file as a device.
pub struct FileDev(pub std::fs::File);
impl ReadAt for FileDev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.0.read_exact_at(buf, off).map_err(|_| ())
    }
}

/// A memory image as a device.
pub struct MemDev(pub Vec<u8>);
impl ReadAt for MemDev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let o = off as usize;
        let e = o.checked_add(buf.len()).ok_or(())?;
        buf.copy_from_slice(self.0.get(o..e).ok_or(())?);
        Ok(())
    }
}

/// A big virtual device: a real head, then a deterministic pattern up to `len` (so files above 4 GiB cost no disk).
pub struct VirtDev {
    pub head: Vec<u8>,
    pub len: u64,
}
pub fn pattern(off: u64) -> u8 {
    ((off ^ (off >> 11) ^ (off >> 23)) % 251) as u8
}
impl ReadAt for VirtDev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        if off.checked_add(buf.len() as u64).ok_or(())? > self.len {
            return Err(());
        }
        for (i, b) in buf.iter_mut().enumerate() {
            let o = off + i as u64;
            *b = if (o as usize) < self.head.len() && o < self.head.len() as u64 { self.head[o as usize] } else { pattern(o) };
        }
        Ok(())
    }
}

pub fn xorriso(args: &[&str]) {
    for a in args.windows(2) {
        if a[0] == "-outdev" || a[0] == "-o" {
            let _ = std::fs::remove_file(a[1]);
        }
    }
    let o = Command::new("xorriso").args(args).output().expect("xorriso (host tool) is needed for these tests");
    assert!(o.status.success(), "xorriso {:?} failed: {}", args, String::from_utf8_lossy(&o.stderr));
}

pub fn limits() -> WalkLimits {
    WalkLimits { max_entries: 1_000_000, max_depth: 256, max_dir_bytes: 1 << 30 }
}

/// path -> node of everything below the root.
pub fn tree<D: ReadAt>(v: &Volume<D>) -> BTreeMap<String, Node> {
    let mut paths: Vec<String> = vec![String::new()];
    let mut out = BTreeMap::new();
    v.walk(0, &limits(), &mut |parent, name, node| {
        let p = format!("{}/{}", paths[parent as usize], name);
        out.insert(p.clone(), node.clone());
        paths.push(p);
        Ok(paths.len() as u64 - 1)
    })
    .unwrap();
    out
}

pub fn read_all<D: ReadAt>(v: &Volume<D>, n: &Node) -> Vec<u8> {
    let mut out = vec![0u8; n.size as usize];
    let mut done = 0;
    while done < out.len() {
        let end = (done + 65536).min(out.len());
        let k = v.read(n, done as u64, &mut out[done..end]).unwrap();
        assert!(k > 0);
        done += k;
    }
    out
}

/// Host tree: path -> (is_dir, symlink target, bytes).
pub fn host_tree(root: &Path) -> BTreeMap<String, (Kind, Option<String>, Vec<u8>, u32)> {
    fn rec(base: &Path, dir: &Path, out: &mut BTreeMap<String, (Kind, Option<String>, Vec<u8>, u32)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            let rel = format!("/{}", p.strip_prefix(base).unwrap().display());
            let md = std::fs::symlink_metadata(&p).unwrap();
            use std::os::unix::fs::PermissionsExt;
            let mode = md.permissions().mode() & 0o7777;
            if md.file_type().is_symlink() {
                out.insert(rel, (Kind::Symlink, Some(std::fs::read_link(&p).unwrap().to_string_lossy().into_owned()), vec![], mode));
            } else if md.is_dir() {
                out.insert(rel, (Kind::Dir, None, vec![], mode));
                rec(base, &p, out);
            } else {
                out.insert(rel, (Kind::File, None, std::fs::read(&p).unwrap(), mode));
            }
        }
    }
    let mut out = BTreeMap::new();
    rec(root, root, &mut out);
    out
}
