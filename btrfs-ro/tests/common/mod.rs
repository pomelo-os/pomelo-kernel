#![allow(dead_code)]
use btrfs_ro::{Kind, ReadAt, Volume};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

pub struct FileDev(pub Mutex<std::fs::File>);
impl ReadAt for FileDev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let mut f = self.0.lock().map_err(|_| ())?;
        f.seek(SeekFrom::Start(off)).map_err(|_| ())?;
        f.read_exact(buf).map_err(|_| ())
    }
}

/// A byte-patched in-memory image (cheap mutation for fuzzing).
pub struct Mem<'a> {
    pub base: &'a [u8],
    pub patches: Vec<(usize, u8)>,
}
impl ReadAt for Mem<'_> {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let off = off as usize;
        let end = off.checked_add(buf.len()).ok_or(())?;
        if end > self.base.len() {
            return Err(());
        }
        buf.copy_from_slice(&self.base[off..end]);
        for &(p, b) in &self.patches {
            if p >= off && p < end {
                buf[p - off] = b;
            }
        }
        Ok(())
    }
}

pub fn work() -> PathBuf {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("btrfs-test");
    std::fs::create_dir_all(&p).unwrap();
    p
}

pub fn has_tools() -> bool {
    ["mkfs.btrfs", "btrfs"].iter().all(|t| Command::new("which").arg(t).output().map(|o| o.status.success()).unwrap_or(false))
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

fn put(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

/// The source tree handed to `mkfs.btrfs --rootdir`.
pub fn source_tree() -> PathBuf {
    static ONCE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = ONCE.lock().unwrap_or_else(|e| e.into_inner());
    let root = work().join("src");
    let done = work().join("src.done");
    if done.exists() {
        return root;
    }
    let _ = std::fs::remove_dir_all(&root);
    let mut r = Rng(0x1234_5678_9abc_def1);
    for s in [0usize, 1, 100, 511, 2047, 2048, 2049, 3000, 4095, 4096, 4097, 65536, 100000, 3_000_000] {
        put(&root, &format!("sizes/f{}", s), &r.bytes(s));
    }
    for i in 0..1500 {
        put(&root, &format!("many/file number {:04} with a long name", i), &r.bytes(i % 50));
    }
    put(&root, &format!("names/{}", "n".repeat(255)), b"long name");
    put(&root, "names/日本語-é-🍊", b"unicode");
    put(&root, "names/UPPER lower", b"case");
    put(&root, "deep/a/b/c/d/e/f/leaf.txt", b"deep");
    std::os::unix::fs::symlink("sizes/f100", root.join("short")).unwrap();
    std::os::unix::fs::symlink("a".repeat(300), root.join("long")).unwrap();
    // mkfifo(1) avoids `unsafe` or a libc dependency in the tests
    assert!(Command::new("mkfifo").arg(root.join("fifo")).status().unwrap().success());
    std::fs::hard_link(root.join("sizes/f100"), root.join("hard")).unwrap();
    // sparse: data at the start and, 200 MiB further, at the end
    let p = root.join("sp/sparse");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut f = std::fs::File::create(&p).unwrap();
    f.write_all(b"head").unwrap();
    f.seek(SeekFrom::Start(200 << 20)).unwrap();
    f.write_all(b"tail").unwrap();
    drop(f);
    put(&root, "text/compressible", &b"The quick brown fox. ".repeat(20000));
    std::fs::write(done, b"").unwrap();
    root
}

pub fn mkfs(name: &str, size_mib: u64, args: &[&str]) -> PathBuf {
    let src = source_tree();
    let img = work().join(format!("{name}.img"));
    let _ = std::fs::remove_file(&img);
    std::fs::File::create(&img).unwrap().set_len(size_mib << 20).unwrap();
    let out = Command::new("mkfs.btrfs").args(["-q", "-f", "-r"]).arg(&src).args(args).arg(&img).output().unwrap();
    assert!(out.status.success(), "mkfs.btrfs {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
    img
}

pub fn open(img: &Path) -> Volume<FileDev> {
    let f = std::fs::File::open(img).unwrap();
    let len = f.metadata().unwrap().len();
    Volume::open(FileDev(Mutex::new(f)), len).unwrap()
}

pub fn fnv(mut h: u64, p: &[u8]) -> u64 {
    for &b in p {
        h = (h ^ b as u64).wrapping_mul(0x100000001b3);
    }
    h
}

/// Expected manifest straight from a host directory.
pub fn host_manifest(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(dir: &Path, rel: &str, out: &mut Vec<String>) {
        let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort_by(|a, b| a.as_encoded_bytes().cmp(b.as_encoded_bytes()));
        for n in names {
            let name = n.to_str().unwrap();
            let p = dir.join(name);
            let path = format!("{}/{}", rel, name);
            let md = std::fs::symlink_metadata(&p).unwrap();
            if md.is_dir() {
                out.push(format!("MANIFEST D {}", path));
                walk(&p, &path, out);
            } else if md.file_type().is_symlink() {
                out.push(format!("MANIFEST L {} -> {}", path, std::fs::read_link(&p).unwrap().to_str().unwrap()));
            } else if md.is_file() {
                let mut h = 0xcbf29ce484222325u64;
                let mut f = std::fs::File::open(&p).unwrap();
                let mut buf = vec![0u8; 1 << 20];
                loop {
                    let n = f.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    h = fnv(h, &buf[..n]);
                }
                out.push(format!("MANIFEST F {} {:016x} {}", md.len(), h, path));
            } else {
                out.push(format!("MANIFEST S {}", path));
            }
        }
    }
    walk(root, "", &mut out);
    out
}

pub fn crate_manifest<R: btrfs_ro::ReadAt>(v: &Volume<R>) -> Vec<String> {
    let mut out = Vec::new();
    fn walk<R: btrfs_ro::ReadAt>(v: &Volume<R>, dir: u64, rel: &str, out: &mut Vec<String>) {
        let mut list = Vec::new();
        v.read_dir(dir, &mut |e| {
            list.push(e.clone());
            true
        })
        .unwrap();
        list.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        for e in list {
            let path = format!("{}/{}", rel, e.name);
            let st = v.stat(e.record).unwrap();
            match st.kind {
                Kind::Dir => {
                    out.push(format!("MANIFEST D {}", path));
                    walk(v, e.record, &path, out);
                }
                Kind::Symlink => out.push(format!("MANIFEST L {} -> {}", path, v.readlink(e.record).unwrap())),
                Kind::File => {
                    let mut h = 0xcbf29ce484222325u64;
                    let mut buf = vec![0u8; 1 << 20];
                    let mut off = 0;
                    loop {
                        let n = v.read_file(e.record, off, &mut buf).unwrap();
                        if n == 0 {
                            break;
                        }
                        h = fnv(h, &buf[..n]);
                        off += n as u64;
                    }
                    out.push(format!("MANIFEST F {} {:016x} {}", st.size, h, path));
                }
                _ => out.push(format!("MANIFEST S {}", path)),
            }
        }
    }
    walk(v, v.root(), "", &mut out);
    out
}
