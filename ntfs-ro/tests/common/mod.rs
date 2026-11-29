#![allow(dead_code)]
use ntfs_ro::{Kind, ReadAt, Volume};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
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

/// An in-memory image with a few overwritten bytes (cheap mutation for fuzzing).
pub struct Overlay<'a> {
    pub base: &'a [u8],
    pub patches: Vec<(usize, u8)>,
}
impl ReadAt for Overlay<'_> {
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

pub fn root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn has_tools() -> bool {
    ["mkntfs", "ntfscat", "ntfsls", "ntfsfix", "python3"].iter().all(|t| Command::new("which").arg(t).output().map(|o| o.status.success()).unwrap_or(false))
}

/// Build (once) a model image: (image path, manifest path).
static BUILD: Mutex<()> = Mutex::new(());

pub fn model(name: &str, args: &[&str]) -> (PathBuf, PathBuf) {
    let _guard = BUILD.lock().unwrap_or_else(|e| e.into_inner());
    let dir = root_dir().join("target").join("ntfs-test");
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join(format!("{name}.img"));
    let man = dir.join(format!("{name}.txt"));
    if !man.exists() || !img.exists() {
        let st = Command::new("python3").arg(root_dir().join("tools/ntfsmodel.py")).arg(&img).arg(&man).args(args).status().unwrap();
        assert!(st.success(), "ntfsmodel.py failed");
    }
    (img, man)
}

pub fn open(path: &PathBuf) -> Volume<FileDev> {
    let f = std::fs::File::open(path).unwrap();
    let len = f.metadata().unwrap().len();
    Volume::open(FileDev(Mutex::new(f)), len).unwrap()
}

pub fn fnv(mut h: u64, p: &[u8]) -> u64 {
    for &b in p {
        h = (h ^ b as u64).wrapping_mul(0x100000001b3);
    }
    h
}

/// Same output as examples/ntfsmanifest.rs.
pub fn manifest<R: ReadAt>(v: &Volume<R>, dir: u64, rel: &str, out: &mut Vec<String>) {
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
                manifest(v, e.record, &path, out);
            }
            Kind::Symlink => out.push(format!("MANIFEST L {} -> {}", path, v.readlink(e.record).unwrap())),
            Kind::Opaque(_) => out.push(format!("MANIFEST L {} -> -", path)),
            Kind::File => {
                let (mut h, mut off, mut buf) = (0xcbf29ce484222325u64, 0u64, vec![0u8; 1 << 20]);
                let mut bad = false;
                loop {
                    match v.read_file(e.record, None, off, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            h = fnv(h, &buf[..n]);
                            off += n as u64;
                        }
                        Err(_) => {
                            bad = true;
                            break;
                        }
                    }
                }
                out.push(if bad { format!("MANIFEST L {} -> -", path) } else { format!("MANIFEST F {} {:016x} {}", off, h, path) });
            }
        }
    }
}
