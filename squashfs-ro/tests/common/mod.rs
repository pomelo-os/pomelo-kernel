// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Shared test support: build trees, run the host's mksquashfs (a TEST tool only), walk images and compare with the tree.
#![allow(dead_code)]

use squashfs_ro::{Kind, ReadAt, Squashfs};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Mem(pub Vec<u8>);

impl ReadAt for Mem {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let o = off as usize;
        let e = o.checked_add(buf.len()).ok_or(())?;
        buf.copy_from_slice(self.0.get(o..e).ok_or(())?);
        Ok(())
    }
}

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

pub fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sqro-{}-{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// Content generator: kind 0 random, 1 compressible text, 2 mixed runs.
pub fn content(seed: u64, len: usize, kind: u8) -> Vec<u8> {
    let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1));
    let mut v = Vec::with_capacity(len);
    match kind {
        0 => {
            while v.len() < len {
                v.extend_from_slice(&r.next().to_le_bytes());
            }
        }
        1 => {
            let words = ["pomelo ", "squash ", "kernel ", "filesystem ", "block ", "fragment ", "metadata ", "\n"];
            while v.len() < len {
                v.extend_from_slice(words[r.below(words.len() as u64) as usize].as_bytes());
            }
        }
        _ => {
            while v.len() < len {
                let n = 1 + r.below(300) as usize;
                if r.below(2) == 0 {
                    let b = r.next() as u8;
                    v.extend(std::iter::repeat(b).take(n));
                } else {
                    for _ in 0..n {
                        v.push(r.next() as u8);
                    }
                }
            }
        }
    }
    v.truncate(len);
    v
}

/// A tree with every shape the format has.  `big` adds a few MiB of data.
pub fn make_tree(root: &Path, big: bool) {
    fs::create_dir_all(root.join("d1/d2/d3")).unwrap();
    let sizes = [0usize, 1, 2, 100, 511, 4095, 4096, 4097, 65535, 65536, 65537, 131071, 131072, 131073, 200_000, 300_001];
    for (i, &n) in sizes.iter().enumerate() {
        fs::write(root.join(format!("f{}_{}", i, n)), content(i as u64 + 1, n, (i % 3) as u8)).unwrap();
    }
    // many tiny files: fragments; and a large directory (index)
    fs::create_dir_all(root.join("many")).unwrap();
    for i in 0..1500 {
        fs::write(root.join(format!("many/file-{:05}.txt", i)), content(1000 + i, (i % 90) as usize + 1, 1)).unwrap();
    }
    fs::write(root.join("d1/d2/d3/deep.bin"), content(77, 9000, 2)).unwrap();
    // deep nesting
    let mut p = root.join("deep");
    for i in 0..40 {
        p = p.join(format!("n{}", i));
    }
    fs::create_dir_all(&p).unwrap();
    fs::write(p.join("bottom"), b"bottom of the tree\n").unwrap();
    // names
    let long = "L".repeat(255);
    fs::write(root.join(&long), b"long name\n").unwrap();
    fs::write(root.join("\u{4e2d}\u{6587}-\u{00e9}\u{00e8}-\u{1f34a}.txt"), "unicode name\n").unwrap();
    fs::write(root.join("with space and 'quote'"), b"x").unwrap();
    // symlinks
    std::os::unix::fs::symlink("f3_100", root.join("sl_short")).unwrap();
    std::os::unix::fs::symlink("/absolute/target/does/not/exist", root.join("sl_dangling")).unwrap();
    std::os::unix::fs::symlink("x".repeat(3000), root.join("sl_long")).unwrap();
    // hard links
    fs::hard_link(root.join("f5_4095"), root.join("hl_a")).unwrap();
    fs::hard_link(root.join("f5_4095"), root.join("d1/hl_b")).unwrap();
    // sparse file: data, a big hole, data
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = fs::File::create(root.join("sparse")).unwrap();
        f.write_all(&content(5, 5000, 0)).unwrap();
        f.seek(SeekFrom::Start(700_000)).unwrap();
        f.write_all(&content(6, 3000, 1)).unwrap();
        f.set_len(1_000_000).unwrap();
    }
    // FIFO and socket
    assert!(Command::new("mkfifo").arg(root.join("fifo")).status().unwrap().success());
    std::mem::forget(std::os::unix::net::UnixListener::bind(root.join("sock")).unwrap());
    fs::set_permissions(root.join("f1_1"), fs::Permissions::from_mode(0o4755)).unwrap();
    fs::set_permissions(root.join("f2_2"), fs::Permissions::from_mode(0o640)).unwrap();
    fs::set_permissions(root.join("d1"), fs::Permissions::from_mode(0o750)).unwrap();
    if big {
        fs::write(root.join("big_random"), content(900, 6 << 20, 0)).unwrap();
        fs::write(root.join("big_text"), content(901, 6 << 20, 1)).unwrap();
        fs::write(root.join("big_mixed"), content(902, 5 << 20, 2)).unwrap();
    }
}

pub fn mksquashfs(tree: &Path, out: &Path, args: &[&str]) -> bool {
    let _ = fs::remove_file(out);
    let st = Command::new("mksquashfs").arg(tree).arg(out).args(["-quiet", "-no-progress", "-noappend"]).args(args).output().unwrap();
    if !st.status.success() {
        eprintln!("mksquashfs {:?}: {}", args, String::from_utf8_lossy(&st.stderr));
    }
    st.status.success()
}

#[derive(Default, Debug)]
pub struct Counts {
    pub files: usize,
    pub dirs: usize,
    pub links: usize,
    pub special: usize,
    pub bytes: u64,
}

/// Walk the image and the host tree together; panic on any difference.  `force_owner` = (uid, gid) when the image was
/// made with -force-uid / -force-gid.
pub fn compare(fs_: &mut Squashfs<Mem>, host: &Path, force_owner: Option<(u32, u32)>) -> Counts {
    let mut c = Counts::default();
    let root = fs_.inode(fs_.root()).unwrap();
    assert_eq!(root.kind, Kind::Dir);
    let mut seen_ino = std::collections::BTreeMap::new();
    walk(fs_, &root, host, force_owner, &mut c, &mut seen_ino, 0);
    c
}

fn walk(
    fs_: &mut Squashfs<Mem>,
    dir: &squashfs_ro::Inode,
    host: &Path,
    force: Option<(u32, u32)>,
    c: &mut Counts,
    seen: &mut std::collections::BTreeMap<u32, u64>,
    depth: usize,
) {
    assert!(depth < 64);
    let mut entries: Vec<(Vec<u8>, u64, u32, Kind)> = Vec::new();
    fs_.read_dir(dir, &mut |d| {
        entries.push((d.name.to_vec(), d.iref, d.ino, d.kind));
        true
    })
    .unwrap();
    let mut host_names: BTreeSet<Vec<u8>> = BTreeSet::new();
    for e in fs::read_dir(host).unwrap() {
        use std::os::unix::ffi::OsStrExt;
        host_names.insert(e.unwrap().file_name().as_bytes().to_vec());
    }
    let img_names: BTreeSet<Vec<u8>> = entries.iter().map(|e| e.0.clone()).collect();
    assert_eq!(img_names, host_names, "directory {:?}", host);
    // names must be sorted (lookup relies on it)
    assert!(entries.windows(2).all(|w| w[0].0 < w[1].0), "unsorted directory {:?}", host);
    for (name, iref, ino, kind) in entries {
        use std::os::unix::ffi::OsStrExt;
        let path = host.join(std::ffi::OsStr::from_bytes(&name));
        let md = fs::symlink_metadata(&path).unwrap();
        let inode = fs_.inode(iref).unwrap();
        assert_eq!(inode.kind, kind, "{:?}", path);
        assert_eq!(inode.ino, ino);
        assert_eq!(inode.mode, md.mode() & 0o7777, "mode {:?}", path);
        assert_eq!(inode.mtime as i64, md.mtime(), "mtime {:?}", path);
        let (u, g) = force.unwrap_or((md.uid(), md.gid()));
        assert_eq!((inode.uid, inode.gid), (u, g), "owner {:?}", path);
        // lookup must agree with the listing
        let (liref, lino, lkind) = fs_.lookup(dir, &name).unwrap();
        assert_eq!((liref, lino, lkind), (iref, ino, kind), "lookup {:?}", path);
        let ft = md.file_type();
        if ft.is_dir() {
            assert_eq!(kind, Kind::Dir);
            c.dirs += 1;
            walk(fs_, &inode, &path, force, c, seen, depth + 1);
        } else if ft.is_file() {
            assert_eq!(kind, Kind::File);
            assert_eq!(inode.size, md.len(), "size {:?}", path);
            assert_eq!(inode.nlink as u64, md.nlink(), "nlink {:?}", path);
            if md.nlink() > 1 {
                if let Some(&prev) = seen.get(&inode.ino) {
                    assert_eq!(prev, iref, "hard links share the inode");
                }
                seen.insert(inode.ino, iref);
            }
            let want = fs::read(&path).unwrap();
            let mut got = vec![0u8; want.len()];
            assert_eq!(fs_.read_file(&inode, 0, &mut got).unwrap(), want.len());
            assert!(got == want, "content {:?}", path);
            // random sub-ranges (page-sized and odd)
            let mut r = Rng(inode.size + 17);
            for _ in 0..8 {
                if want.is_empty() {
                    break;
                }
                let off = r.below(want.len() as u64);
                let len = 1 + r.below(70_000) as usize;
                let mut b = vec![0u8; len];
                let n = fs_.read_file(&inode, off, &mut b).unwrap();
                assert_eq!(n, len.min(want.len() - off as usize));
                assert!(b[..n] == want[off as usize..off as usize + n], "range {:?} {} {}", path, off, len);
            }
            assert_eq!(fs_.read_file(&inode, want.len() as u64, &mut [0u8; 8]).unwrap(), 0);
            c.files += 1;
            c.bytes += md.len();
        } else if ft.is_symlink() {
            assert_eq!(kind, Kind::Symlink);
            let t = fs::read_link(&path).unwrap();
            assert_eq!(fs_.read_link(&inode).unwrap(), t.as_os_str().as_bytes());
            assert_eq!(inode.size, t.as_os_str().len() as u64);
            c.links += 1;
        } else if ft.is_fifo() {
            assert_eq!(kind, Kind::Fifo);
            c.special += 1;
        } else if ft.is_socket() {
            assert_eq!(kind, Kind::Socket);
            c.special += 1;
        } else {
            panic!("unexpected host file type {:?}", path);
        }
    }
}

pub fn load(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

/// Open and walk every reachable inode with hard limits; never panics, returns the work done.
pub fn torture_walk(img: Vec<u8>) -> usize {
    let len = img.len() as u64;
    let Ok(mut s) = Squashfs::open(Mem(img), len) else { return 0 };
    let mut work = 0usize;
    let mut stack = vec![(s.root(), 0usize)];
    let mut seen = BTreeSet::new();
    while let Some((iref, depth)) = stack.pop() {
        work += 1;
        if work > 4000 || depth > 40 || !seen.insert(iref) {
            continue;
        }
        let Ok(i) = s.inode(iref) else { continue };
        match i.kind {
            Kind::Dir => {
                let mut kids = Vec::new();
                let mut n = 0;
                let _ = s.read_dir(&i, &mut |d| {
                    kids.push((d.iref, d.name.to_vec()));
                    n += 1;
                    n < 2000
                });
                for (k, name) in kids.into_iter().take(40) {
                    let _ = s.lookup(&i, &name);
                    stack.push((k, depth + 1));
                }
            }
            Kind::File => {
                let mut buf = vec![0u8; 70_000];
                let _ = s.read_file(&i, 0, &mut buf);
                let _ = s.read_file(&i, i.size / 2, &mut buf[..5000]);
            }
            Kind::Symlink => {
                let _ = s.read_link(&i);
            }
            _ => {}
        }
    }
    work
}
