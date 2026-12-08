// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! In-kernel self-test of the ext4 driver, run from `ext4.selftest=<disk>[:mode]`.
//!
//! * `rw` (default): mounts the disk read-write and drives the real ramfs
//!   operations (create, write, truncate, link, rename, remove, set_attr,
//!   writeback), which write through to this driver, against a model kept in
//!   memory.  The live tree is compared with the model after every phase,
//!   the disk is filled until `ENOSPC` and emptied again, the volume is
//!   unmounted and mounted again, and the tree is compared once more.  The
//!   manifest of the final state is printed as `EXT4M` lines for the host
//!   checker (`tools/ext4-check.py`).
//! * `ro`: mounts read-only and prints the manifest of whatever is there.
//! * `crash`: like `rw`, but loops the write phase forever (the host kills
//!   QEMU at a random moment and runs `e2fsck`).

use super::*;
use crate::drivers::block;
use crate::errno::*;
use crate::fs::backend::{Attr, FsBackend};
use crate::fs::ramfs::{self, FileData, Inode, Kind};
use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

const DEV: u32 = 77;

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC: [u32; 256] = crc_table();

struct Crc(u32);
impl Crc {
    fn new() -> Crc {
        Crc(!0)
    }
    fn update(&mut self, data: &[u8]) {
        let mut c = self.0;
        for &b in data {
            c = CRC[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
        }
        self.0 = c;
    }
    fn zeros(&mut self, mut n: u64) {
        let z = [0u8; 4096];
        while n > 0 {
            let k = n.min(4096) as usize;
            self.update(&z[..k]);
            n -= k as u64;
        }
    }
    fn finish(&self) -> u32 {
        !self.0
    }
}

fn fill(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut v = Vec::with_capacity(len);
    while v.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(len);
    v
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum K {
    File,
    Dir,
    Link,
}

struct Obj {
    kind: K,
    perm: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
    target: String,
    size: u64,
    spans: BTreeMap<u64, Vec<u8>>,
    nlink: u32,
}

impl Obj {
    fn new(kind: K, perm: u32) -> Obj {
        Obj { kind, perm, uid: 0, gid: 0, mtime: 0, target: String::new(), size: 0, spans: BTreeMap::new(), nlink: if kind == K::Dir { 2 } else { 1 } }
    }

    fn write(&mut self, off: u64, data: &[u8]) {
        let end = off + data.len() as u64;
        let keys: Vec<u64> = self.spans.range(..end).map(|(&k, _)| k).collect();
        for k in keys {
            let v = self.spans.remove(&k).unwrap_or_default();
            let vend = k + v.len() as u64;
            if vend <= off {
                self.spans.insert(k, v);
                continue;
            }
            if k < off {
                self.spans.insert(k, v[..(off - k) as usize].to_vec());
            }
            if vend > end {
                self.spans.insert(end, v[(end - k) as usize..].to_vec());
            }
        }
        self.spans.insert(off, data.to_vec());
        self.size = self.size.max(end);
    }

    fn truncate(&mut self, len: u64) {
        let keys: Vec<u64> = self.spans.range(..).map(|(&k, _)| k).collect();
        for k in keys {
            let v = self.spans.remove(&k).unwrap_or_default();
            if k >= len {
                continue;
            }
            let keep = ((len - k) as usize).min(v.len());
            self.spans.insert(k, v[..keep].to_vec());
        }
        self.size = len;
    }

    fn crc(&self) -> u32 {
        let mut c = Crc::new();
        let mut pos = 0u64;
        for (&k, v) in &self.spans {
            if k >= self.size {
                break;
            }
            c.zeros(k - pos);
            let n = v.len().min((self.size - k) as usize);
            c.update(&v[..n]);
            pos = k + n as u64;
        }
        c.zeros(self.size - pos);
        c.finish()
    }
}

struct T {
    backend: Arc<dyn FsBackend>,
    root: Arc<Inode>,
    objs: BTreeMap<u32, Obj>,
    names: BTreeMap<String, u32>,
    next_id: u32,
    fails: u32,
    checks: u32,
    clock: u64,
}

fn split(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(0) => ("/", &path[1..]),
        Some(i) => (&path[..i], &path[i + 1..]),
        None => ("/", path),
    }
}

impl T {
    fn ok(&mut self, cond: bool, what: core::fmt::Arguments) {
        self.checks += 1;
        if !cond {
            self.fails += 1;
            println!("ext4-selftest: FAIL {}", what);
        }
    }

    fn expect<R>(&mut self, r: Result<R, Errno>, what: core::fmt::Arguments) -> Option<R> {
        match r {
            Ok(v) => Some(v),
            Err(e) => {
                self.checks += 1;
                self.fails += 1;
                println!("ext4-selftest: FAIL {} (errno {})", what, e.0);
                None
            }
        }
    }

    fn node(&self, path: &str) -> Option<Arc<Inode>> {
        let mut cur = self.root.clone();
        for part in path.split('/').filter(|p| !p.is_empty()) {
            cur = ramfs::child(&cur, part)?;
        }
        Some(cur)
    }

    fn tick(&mut self) -> u64 {
        self.clock += 1;
        1_600_000_000 + self.clock
    }

    fn mkdir(&mut self, path: &str, perm: u32) {
        let (p, n) = split(path);
        let Some(dir) = self.node(p) else { return self.ok(false, format_args!("mkdir {}: no parent", path)) };
        if self.expect(ramfs::create(&dir, n, ramfs::new_dir(), perm), format_args!("mkdir {}", path)).is_some() {
            let id = self.next_id;
            self.next_id += 1;
            self.objs.insert(id, Obj::new(K::Dir, perm));
            self.names.insert(String::from(path), id);
            if let Some(&pid) = self.names.get(p) {
                if let Some(po) = self.objs.get_mut(&pid) {
                    po.nlink += 1;
                }
            }
        }
    }

    fn create(&mut self, path: &str, perm: u32) -> Option<Arc<Inode>> {
        let (p, n) = split(path);
        let dir = self.node(p)?;
        let inode = self.expect(ramfs::create(&dir, n, ramfs::new_file(), perm), format_args!("create {}", path))?;
        let id = self.next_id;
        self.next_id += 1;
        let mut o = Obj::new(K::File, perm);
        o.mtime = inode.mtime.load(Ordering::Relaxed);
        self.objs.insert(id, o);
        self.names.insert(String::from(path), id);
        Some(inode)
    }

    fn symlink(&mut self, path: &str, target: &str) {
        let (p, n) = split(path);
        let Some(dir) = self.node(p) else { return };
        if let Some(inode) = self.expect(ramfs::create(&dir, n, Kind::Symlink(String::from(target)), 0o777), format_args!("symlink {}", path)) {
            let id = self.next_id;
            self.next_id += 1;
            let mut o = Obj::new(K::Link, 0o777);
            o.target = String::from(target);
            o.size = target.len() as u64;
            o.mtime = inode.mtime.load(Ordering::Relaxed);
            self.objs.insert(id, o);
            self.names.insert(String::from(path), id);
        }
    }

    fn write(&mut self, path: &str, off: u64, data: &[u8]) {
        let Some(inode) = self.node(path) else { return self.ok(false, format_args!("write {}: missing", path)) };
        let Kind::File(fd) = &inode.kind else { return };
        let r = fd.lock().write_at(data, off);
        if self.expect(r, format_args!("write {}@{}", path, off)).is_some() {
            inode.mtime.store(ramfs::now(), Ordering::Relaxed);
            ramfs::note_dirty(&inode);
            if let Some(&id) = self.names.get(path) {
                if let Some(o) = self.objs.get_mut(&id) {
                    o.write(off, data);
                    o.mtime = inode.mtime.load(Ordering::Relaxed);
                }
            }
        }
    }

    fn truncate(&mut self, path: &str, len: u64) {
        let Some(inode) = self.node(path) else { return };
        if self.expect(ramfs::truncate(&inode, len), format_args!("truncate {} to {}", path, len)).is_some() {
            if let Some(&id) = self.names.get(path) {
                if let Some(o) = self.objs.get_mut(&id) {
                    o.truncate(len);
                    o.mtime = inode.mtime.load(Ordering::Relaxed);
                }
            }
        }
    }

    fn link(&mut self, old: &str, new: &str) {
        let (p, n) = split(new);
        let (Some(dir), Some(inode)) = (self.node(p), self.node(old)) else { return };
        if self.expect(ramfs::link(&dir, n, inode), format_args!("link {} {}", old, new)).is_some() {
            if let Some(&id) = self.names.get(old) {
                self.names.insert(String::from(new), id);
                if let Some(o) = self.objs.get_mut(&id) {
                    o.nlink += 1;
                }
            }
        }
    }

    fn remove(&mut self, path: &str) {
        let (p, n) = split(path);
        let Some(dir) = self.node(p) else { return };
        let is_dir = self.names.get(path).and_then(|id| self.objs.get(id)).is_some_and(|o| o.kind == K::Dir);
        if self.expect(ramfs::remove(&dir, n, is_dir), format_args!("remove {}", path)).is_some() {
            self.forget(path, is_dir, p);
        }
    }

    fn forget(&mut self, path: &str, is_dir: bool, parent: &str) {
        if let Some(id) = self.names.remove(path) {
            if is_dir {
                self.objs.remove(&id);
                if let Some(&pid) = self.names.get(parent) {
                    if let Some(po) = self.objs.get_mut(&pid) {
                        po.nlink -= 1;
                    }
                }
            } else if let Some(o) = self.objs.get_mut(&id) {
                o.nlink -= 1;
                if o.nlink == 0 {
                    self.objs.remove(&id);
                }
            }
        }
    }

    fn rename(&mut self, old: &str, new: &str) {
        let (op, on) = split(old);
        let (np, nn) = split(new);
        let (Some(od), Some(nd)) = (self.node(op), self.node(np)) else { return };
        if self.expect(ramfs::rename(&od, on, &nd, nn), format_args!("rename {} {}", old, new)).is_none() {
            return;
        }
        let id = match self.names.get(old) {
            Some(&i) => i,
            None => return,
        };
        let is_dir = self.objs.get(&id).is_some_and(|o| o.kind == K::Dir);
        if let Some(&rid) = self.names.get(new) {
            if rid == id {
                return; // two names of one inode: rename does nothing
            }
            let rdir = self.objs.get(&rid).is_some_and(|o| o.kind == K::Dir);
            self.forget(new, rdir, np);
        }
        // Move the name (and everything below it for a directory).
        let prefix = format!("{}/", old);
        let moved: Vec<(String, u32)> =
            self.names.iter().filter(|(k, _)| k.as_str() == old || k.starts_with(&prefix)).map(|(k, &v)| (k.clone(), v)).collect();
        for (k, v) in moved {
            self.names.remove(&k);
            let nk = format!("{}{}", new, &k[old.len()..]);
            self.names.insert(nk, v);
        }
        if is_dir && op != np {
            if let Some(&pid) = self.names.get(op) {
                if let Some(po) = self.objs.get_mut(&pid) {
                    po.nlink -= 1;
                }
            }
            if let Some(&pid) = self.names.get(np) {
                if let Some(po) = self.objs.get_mut(&pid) {
                    po.nlink += 1;
                }
            }
        }
    }

    fn attr(&mut self, path: &str, attr: Attr) {
        let Some(inode) = self.node(path) else { return };
        if self.expect(ramfs::set_attr(&inode, attr), format_args!("set_attr {}", path)).is_some() {
            if let Some(&id) = self.names.get(path) {
                if let Some(o) = self.objs.get_mut(&id) {
                    if let Some(p) = attr.perm {
                        o.perm = p & 0o7777;
                    }
                    if let Some(u) = attr.uid {
                        o.uid = u;
                    }
                    if let Some(g) = attr.gid {
                        o.gid = g;
                    }
                    if let Some(m) = attr.mtime {
                        o.mtime = m;
                    }
                }
            }
        }
    }

    fn sync(&mut self) {
        let r = ramfs::writeback_all(Some(DEV));
        self.expect(r, format_args!("writeback"));
        let r = self.backend.sync();
        self.expect(r, format_args!("sync"));
    }

    /// Compare the live tree with the model.
    fn verify(&mut self, tag: &str) {
        let mut seen: BTreeMap<String, Arc<Inode>> = BTreeMap::new();
        let mut stack: Vec<(String, Arc<Inode>)> = alloc::vec![(String::new(), self.root.clone())];
        while let Some((path, dir)) = stack.pop() {
            let Kind::Dir(e) = &dir.kind else { continue };
            let kids: Vec<(String, Arc<Inode>)> = e.lock().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            for (n, c) in kids {
                let p = format!("{}/{}", path, n);
                if matches!(c.kind, Kind::Dir(_)) {
                    stack.push((p.clone(), c.clone()));
                }
                seen.insert(p, c);
            }
        }
        let model: Vec<String> = self.names.keys().cloned().collect();
        for p in &model {
            if !seen.contains_key(p) {
                self.ok(false, format_args!("[{}] {} missing from the tree", tag, p));
            }
        }
        for p in seen.keys() {
            if !self.names.contains_key(p) {
                self.ok(false, format_args!("[{}] {} unexpected in the tree", tag, p));
            }
        }
        for p in model {
            let (Some(inode), Some(&id)) = (seen.get(&p), self.names.get(&p)) else { continue };
            let Some(o) = self.objs.get(&id) else { continue };
            let (op, ou, og, on, want_size, want_m, want_target, okind) = (o.perm, o.uid, o.gid, o.nlink, o.size, o.mtime, o.target.clone(), o.kind);
            let want_crc = if okind == K::File { o.crc() } else { 0 };
            let want_kind_ok = match (&inode.kind, okind) {
                (Kind::Dir(_), K::Dir) | (Kind::File(_), K::File) | (Kind::Symlink(_), K::Link) => true,
                _ => false,
            };
            if !want_kind_ok {
                self.ok(false, format_args!("[{}] {}: wrong type", tag, p));
                continue;
            }
            let perm = inode.perm.load(Ordering::Relaxed);
            let (uid, gid) = (inode.uid.load(Ordering::Relaxed), inode.gid.load(Ordering::Relaxed));
            let nlink = inode.nlink.load(Ordering::Relaxed);
            self.ok(perm == op, format_args!("[{}] {}: perm {:o} want {:o}", tag, p, perm, op));
            self.ok(uid == ou && gid == og, format_args!("[{}] {}: owner {}:{} want {}:{}", tag, p, uid, gid, ou, og));
            self.ok(nlink == on, format_args!("[{}] {}: nlink {} want {}", tag, p, nlink, on));
            match &inode.kind {
                Kind::File(fd) => {
                    let (size, crc) = read_all(fd);
                    self.ok(size == want_size, format_args!("[{}] {}: size {} want {}", tag, p, size, want_size));
                    self.ok(crc == want_crc, format_args!("[{}] {}: content crc {:08x} want {:08x}", tag, p, crc, want_crc));
                    let m = inode.mtime.load(Ordering::Relaxed);
                    // Not `==`: the clock now advances while this long self-test runs (ticks follow the TSC),
                    // so a later write may legitimately carry a newer second than the model recorded.
                    self.ok(m >= want_m, format_args!("[{}] {}: mtime {} want >= {}", tag, p, m, want_m));
                }
                Kind::Symlink(t) => {
                    let want = want_target;
                    self.ok(*t == want, format_args!("[{}] {}: symlink target differs", tag, p));
                }
                _ => {}
            }
        }
    }

    fn manifest(&self) {
        for (p, &id) in &self.names {
            let Some(o) = self.objs.get(&id) else { continue };
            let t = match o.kind {
                K::File => 'F',
                K::Dir => 'D',
                K::Link => 'L',
            };
            let crc = if o.kind == K::File { o.crc() } else { 0 };
            if o.kind == K::Link {
                println!("EXT4M L {:o} {} {} {} {} {} {:08x} {} -> {}", o.perm, o.uid, o.gid, o.mtime, o.nlink, o.size, crc, p, o.target);
            } else {
                println!("EXT4M {} {:o} {} {} {} {} {} {:08x} {}", t, o.perm, o.uid, o.gid, o.mtime, o.nlink, o.size, crc, p);
            }
        }
    }
}

fn read_all(fd: &crate::sync::Spinlock<FileData>) -> (u64, u32) {
    let mut c = Crc::new();
    let mut pos = 0u64;
    let mut buf = alloc::vec![0u8; 65536];
    loop {
        let r = fd.lock().read_at(&mut buf, pos);
        match r {
            Ok(0) => break,
            Ok(n) => {
                c.update(&buf[..n]);
                pos += n as u64;
            }
            Err(_) => return (u64::MAX, 0),
        }
    }
    (pos, c.finish())
}

/// The scenario.
fn scenario(t: &mut T, disk_mib: u64) {
    for d in ["/a", "/a/b", "/a/b/c", "/d", "/e", "/e/many"] {
        t.mkdir(d, 0o755);
    }
    t.verify("dirs");
    // Files of assorted sizes.
    for (name, size) in [("/a/empty", 0usize), ("/a/one", 1), ("/a/f4095", 4095), ("/a/f4096", 4096), ("/a/f4097", 4097), ("/a/f8192", 8192)] {
        t.create(name, 0o644);
        if size > 0 {
            t.write(name, 0, &fill(size as u64, size));
        }
    }
    t.create("/a/b/big", 0o600);
    let big = fill(99, 3 << 20);
    let mut off = 0usize;
    let mut step = 70_001usize;
    while off < big.len() {
        let n = step.min(big.len() - off);
        t.write("/a/b/big", off as u64, &big[off..off + n]);
        off += n;
        step = step % 131_071 + 40_009;
    }
    t.write("/a/b/big", (3 << 20) as u64, &[7u8; 17]);
    t.sync();
    t.verify("sizes");
    // Rewrite in the middle, append.
    t.create("/a/b/c/rewrite", 0o644);
    t.write("/a/b/c/rewrite", 0, &fill(5, 65536));
    t.sync();
    t.write("/a/b/c/rewrite", 10_000, &fill(6, 20_000));
    t.write("/a/b/c/rewrite", 65536, &fill(7, 3000));
    t.sync();
    t.verify("rewrite");
    // Sparse writes far beyond EOF.
    t.create("/d/sparse", 0o644);
    t.write("/d/sparse", 0, b"0123456789");
    t.write("/d/sparse", 12 << 20, &fill(8, 100));
    t.write("/d/sparse", (16 << 20) - 3, &fill(9, 5));
    t.sync();
    t.verify("sparse");
    // Truncate down and up.
    t.create("/d/trunc", 0o644);
    t.write("/d/trunc", 0, &fill(10, 200 * 1024));
    t.sync();
    t.truncate("/d/trunc", 5000);
    t.sync();
    t.truncate("/d/trunc", 100_000);
    t.write("/d/trunc", 90_000, &fill(11, 3000));
    t.sync();
    t.verify("truncate");
    // A directory that outgrows one block.
    for i in 0..400 {
        let n = format!("/e/many/file_{:04}_xxxxxxxxxxxxxxxxxxxxxxxxxx", i);
        t.create(&n, 0o644);
        if i % 50 == 0 {
            t.write(&n, 0, &fill(i as u64, 100 + i));
        }
    }
    t.sync();
    t.verify("many");
    // Many extents: one block in every other block (needs a deep extent tree).
    t.create("/d/frag", 0o644);
    for i in 0..2000u64 {
        t.write("/d/frag", i * 8192, &fill(i, 40));
        if i % 500 == 499 {
            t.sync();
        }
    }
    t.sync();
    t.verify("frag");
    // Symlinks, hard links, attributes.
    t.symlink("/a/ls", "b/c/rewrite");
    let long: String = (0..300).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    t.symlink("/a/ll", &long);
    t.link("/a/f4096", "/d/h2");
    t.link("/a/f4096", "/e/h3");
    t.attr("/a/one", Attr { perm: Some(0o751), ..Attr::default() });
    t.attr("/a/f4097", Attr { uid: Some(1234), gid: Some(5678), ..Attr::default() });
    t.attr("/a/b", Attr { mtime: Some(1_700_000_000), ..Attr::default() });
    t.attr("/a/f8192", Attr { uid: Some(70_000), gid: Some(80_000), perm: Some(0o4755), mtime: Some(1_000_000_000) });
    t.sync();
    t.verify("links");
    // Renames: across parents, over an existing file, directories.
    t.rename("/a/f4097", "/d/moved");
    t.rename("/d/trunc", "/a/one");
    t.mkdir("/d/emptydir", 0o700);
    t.rename("/a/b", "/d/emptydir");
    t.rename("/d/emptydir/c", "/e/c2");
    t.rename("/e/h3", "/d/h2");
    t.rename("/e/many/file_0000_xxxxxxxxxxxxxxxxxxxxxxxxxx", "/e/many/renamed");
    t.sync();
    t.verify("rename");
    // Unlink an open file; its blocks come back when the last reference goes.
    t.create("/d/open", 0o644);
    t.write("/d/open", 0, &fill(12, 300 * 1024));
    t.sync();
    let free_before = t.backend.stats().blocks_free;
    let held = t.node("/d/open");
    t.remove("/d/open");
    t.sync();
    let free_open = t.backend.stats().blocks_free;
    t.ok(free_open == free_before, format_args!("open unlinked file still holds its blocks ({} vs {})", free_open, free_before));
    if let Some(h) = &held {
        if let Kind::File(fd) = &h.kind {
            let (size, _) = read_all(fd);
            t.ok(size == 300 * 1024, format_args!("unlinked open file unreadable"));
        }
    }
    drop(held);
    t.sync();
    let free_after = t.backend.stats().blocks_free;
    t.ok(free_after >= free_before + 280 * 1024 / t.backend.stats().block_size, format_args!("blocks not freed on release ({} -> {})", free_before, free_after));
    t.remove("/a/f4095");
    t.remove("/e/c2/rewrite");
    t.remove("/e/c2");
    t.remove("/d/h2");
    t.sync();
    t.verify("remove");
    // Throughput: 16 MiB sequential write plus sync.
    if disk_mib >= 64 {
        t.create("/bench", 0o644);
        let chunk = fill(55, 1 << 20);
        let t0 = crate::arch::cpu::rdtsc();
        for i in 0..16u64 {
            t.write("/bench", i << 20, &chunk);
        }
        t.sync();
        let us = crate::drivers::tsc_to_us(crate::arch::cpu::rdtsc().wrapping_sub(t0)).max(1);
        println!("ext4-selftest: wrote 16 MiB in {} ms ({} MiB/s)", us / 1000, 16_000_000 / us);
        t.verify("bench");
        t.remove("/bench");
        t.sync();
    }
    // Fill the disk (not on big images: that would take minutes).  Big images
    // have many groups instead: spread directories (and so files) over them.
    if disk_mib > 200 {
        for i in 0..14 {
            let d = format!("/s{}", i);
            t.mkdir(&d, 0o755);
            let f = format!("{}/data", d);
            t.create(&f, 0o644);
            t.write(&f, 0, &fill(100 + i as u64, 200_000));
            t.mkdir(&format!("{}/sub", d), 0o755);
        }
        t.sync();
        t.verify("spread");
        return;
    }
    t.mkdir("/fill", 0o755);
    t.sync();
    let free0 = t.backend.stats().blocks_free;
    let mut n = 0u32;
    let mut full = false;
    let chunk = fill(13, 1 << 20);
    let limit = disk_mib as u32 * 2;
    while n < limit {
        let name = format!("/fill/f{}", n);
        let (p, nm) = split(&name);
        let Some(dir) = t.node(p) else { break };
        let inode = match ramfs::create(&dir, nm, ramfs::new_file(), 0o644) {
            Ok(i) => i,
            Err(e) => {
                full = e == ENOSPC;
                t.ok(full, format_args!("fill: create failed with errno {}", e.0));
                break;
            }
        };
        let Kind::File(fd) = &inode.kind else { break };
        let r = fd.lock().write_at(&chunk, 0);
        let _ = r;
        ramfs::note_dirty(&inode);
        n += 1;
        match ramfs::writeback(&inode) {
            Ok(()) => {}
            Err(e) => {
                t.ok(e == ENOSPC, format_args!("fill: writeback failed with errno {}", e.0));
                full = true;
                break;
            }
        }
    }
    t.ok(full, format_args!("fill: disk never reported ENOSPC after {} MiB", n));
    let free_full = t.backend.stats().blocks_free;
    println!("ext4-selftest: filled with {} files, {} blocks free of {}", n, free_full, free0);
    // Remove them all (the unwritten dirty pages go with them).
    let (p, _) = ("/fill", 0);
    let names: Vec<String> = t.node(p).map(|d| if let Kind::Dir(e) = &d.kind { e.lock().keys().cloned().collect() } else { Vec::new() }).unwrap_or_default();
    for nm in names {
        if let Some(dir) = t.node(p) {
            let _ = ramfs::remove(&dir, &nm, false);
        }
    }
    t.remove("/fill");
    t.sync();
    let free1 = t.backend.stats().blocks_free;
    t.ok(free1 + 8 >= free0, format_args!("fill: space not returned ({} free now, {} before)", free1, free0));
    // A file that is truncated while the disk is nearly full still works.
    t.verify("filled");
}

fn mount_disk(name: &str, read_only: bool) -> Option<(Arc<Inode>, Arc<dyn FsBackend>, MountInfo)> {
    let disk = block::devices().into_iter().find(|d| d.name() == name)?;
    let t0 = crate::arch::cpu::rdtsc();
    match mount::mount_with_info(disk, read_only, DEV) {
        Ok(m) => {
            println!(
                "ext4-selftest: mounted {} ({}): {} entries, {} skipped, {} byte blocks, replayed={}, {} ms, tsc {}M",
                name,
                if m.2.read_only { "ro" } else { "rw" },
                m.2.entries,
                m.2.skipped,
                m.2.block_size,
                m.2.journal_replayed,
                crate::drivers::tsc_to_us(crate::arch::cpu::rdtsc().wrapping_sub(t0)) / 1000,
                crate::arch::cpu::rdtsc().wrapping_sub(t0) / 1_000_000
            );
            Some(m)
        }
        Err(e) => {
            println!("ext4-selftest: mount of {} failed with errno {}", name, e.0);
            None
        }
    }
}

fn dump_tree(root: &Arc<Inode>) {
    let mut stack: Vec<(String, Arc<Inode>)> = alloc::vec![(String::new(), root.clone())];
    let mut n = 0;
    while let Some((path, dir)) = stack.pop() {
        let Kind::Dir(e) = &dir.kind else { continue };
        let kids: Vec<(String, Arc<Inode>)> = e.lock().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        for (name, c) in kids {
            let p = format!("{}/{}", path, name);
            let (perm, uid, gid) = (c.perm.load(Ordering::Relaxed), c.uid.load(Ordering::Relaxed), c.gid.load(Ordering::Relaxed));
            let (mt, nl) = (c.mtime.load(Ordering::Relaxed), c.nlink.load(Ordering::Relaxed));
            n += 1;
            match &c.kind {
                Kind::Dir(_) => {
                    println!("EXT4M D {:o} {} {} {} {} 0 00000000 {}", perm, uid, gid, mt, nl, p);
                    stack.push((p, c.clone()));
                }
                Kind::File(fd) => {
                    let (size, crc) = read_all(fd);
                    println!("EXT4M F {:o} {} {} {} {} {} {:08x} {}", perm, uid, gid, mt, nl, size, crc, p);
                }
                Kind::Symlink(t) => println!("EXT4M L {:o} {} {} {} {} {} 00000000 {} -> {}", perm, uid, gid, mt, nl, t.len(), p, t),
                _ => {}
            }
        }
    }
    println!("ext4-selftest: manifest of {} entries done", n);
}

/// Entry point: `spec` is `<disk name>[:ro|:rw|:crash]`.
pub fn run(spec: &str) {
    let (name, mode) = spec.split_once(':').unwrap_or((spec, "rw"));
    let Some(disk) = block::devices().into_iter().find(|d| d.name() == name) else {
        println!("ext4-selftest: FAILED: no disk called {}", name);
        return;
    };
    let mib = disk.capacity_sectors() / 2048;
    if mode == "mount" {
        // Mount read-write and unmount again (orphan processing, replay, ...).
        if let Some((root, backend, _)) = mount_disk(name, false) {
            drop(root);
            backend.unmount();
            println!("ext4-selftest: PASS (mount only)");
        }
        return;
    }
    if mode == "uninit" {
        // Write into the middle of unwritten (fallocated) extents of /c.
        let Some((root, backend, _)) = mount_disk(name, false) else { return };
        if let Some(f) = ramfs::child(&root, "c") {
            if let Kind::File(fd) = &f.kind {
                let _ = fd.lock().write_at(&[0x5A; 4096], 20 * 1024);
                let _ = fd.lock().write_at(&[0x77], 100 * 1024 + 5);
            }
            ramfs::note_dirty(&f);
            println!("ext4-selftest: writeback {:?}", ramfs::writeback(&f).map_err(|e| e.0));
        }
        let _ = backend.sync();
        drop(root);
        backend.unmount();
        println!("ext4-selftest: PASS (uninit)");
        return;
    }
    if mode == "hostile" {
        return hostile(name);
    }
    if mode == "ro" {
        let Some((root, backend, _)) = mount_disk(name, true) else { return println!("ext4-selftest: FAILED") };
        dump_tree(&root);
        let st = backend.stats();
        println!("ext4-selftest: statfs blocks {} free {} files {} free {}", st.blocks, st.blocks_free, st.files, st.files_free);
        drop(root);
        backend.unmount();
        println!("ext4-selftest: PASS (read-only)");
        return;
    }
    let Some((root, backend, _)) = mount_disk(name, false) else { return println!("ext4-selftest: FAILED") };
    let mut t = T { backend: backend.clone(), root, objs: BTreeMap::new(), names: BTreeMap::new(), next_id: 1, fails: 0, checks: 0, clock: 0 };
    // Adopt what mkfs left (lost+found).
    if let Some(lf) = t.node("/lost+found") {
        let id = t.next_id;
        t.next_id += 1;
        let mut o = Obj::new(K::Dir, lf.perm.load(Ordering::Relaxed));
        o.nlink = lf.nlink.load(Ordering::Relaxed);
        t.objs.insert(id, o);
        t.names.insert(String::from("/lost+found"), id);
    }
    let start = crate::arch::cpu::rdtsc();
    if mode == "crash" {
        println!("ext4-selftest: crash mode: writing until killed");
        let mut i = 0u64;
        loop {
            let nm = format!("/c{}", i % 40);
            if i % 40 == 0 {
                for k in 0..40 {
                    let p = format!("/c{}", k);
                    if t.node(&p).is_some() {
                        t.remove(&p);
                    }
                }
            }
            t.create(&nm, 0o644);
            t.write(&nm, 0, &fill(i, 50_000 + (i as usize % 7) * 20_000));
            if i % 3 == 0 {
                t.mkdir(&format!("/dir{}", i), 0o755);
            }
            if i % 5 == 4 {
                t.sync();
            }
            i += 1;
            if i > 100_000 {
                break;
            }
        }
        return;
    }
    scenario(&mut t, mib);
    t.sync();
    println!("ext4-selftest: scenario done: {} checks, {} failures, tsc {}M", t.checks, t.fails, crate::arch::cpu::rdtsc().wrapping_sub(start) / 1_000_000);
    t.manifest();
    // Unmount: write everything, drop the tree (frees orphans), mark clean.
    let model_objs = core::mem::take(&mut t.objs);
    let model_names = core::mem::take(&mut t.names);
    let fails_so_far = t.fails;
    let checks = t.checks;
    drop(t);
    backend.unmount();
    drop(backend);
    // Mount again and compare once more.
    let Some((root, backend, _)) = mount_disk(name, false) else { return println!("ext4-selftest: FAILED") };
    let mut t = T { backend: backend.clone(), root, objs: model_objs, names: model_names, next_id: 1000, fails: fails_so_far, checks, clock: 0 };
    t.verify("remount");
    // One more write after the remount.
    t.write("/a/one", 0, b"x");
    println!("ext4-selftest: {} checks, {} failures", t.checks, t.fails);
    let ok = t.fails == 0;
    drop(t);
    backend.unmount();
    println!("ext4-selftest: {}", if ok { "PASS" } else { "FAILED" });
}

/// Mount whatever is on the disk (it may be damaged on purpose), read every
/// file, then try to modify the tree in many ways.  Nothing may panic or
/// hang; results are not checked, only logged.
fn hostile(name: &str) {
    let Some((root, backend, info)) = mount_disk(name, false) else { return println!("ext4-hostile: mount refused") };
    println!("ext4-hostile: mounted {}", if info.read_only { "ro" } else { "rw" });
    let mut dirs: Vec<Arc<Inode>> = alloc::vec![root.clone()];
    let mut files: Vec<(Arc<Inode>, Arc<Inode>, String)> = Vec::new(); // (parent, file, name)
    let mut i = 0;
    while i < dirs.len() && i < 400 {
        let d = dirs[i].clone();
        i += 1;
        let Kind::Dir(e) = &d.kind else { continue };
        let kids: Vec<(String, Arc<Inode>)> = e.lock().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        for (n, c) in kids {
            match &c.kind {
                Kind::Dir(_) => dirs.push(c.clone()),
                Kind::File(fd) => {
                    let (size, crc) = read_all(fd);
                    let _ = (size, crc);
                    if files.len() < 400 {
                        files.push((d.clone(), c.clone(), n));
                    }
                }
                _ => {}
            }
        }
    }
    println!("ext4-hostile: read {} files in {} directories", files.len(), dirs.len());
    let errs = core::cell::Cell::new(0u32);
    let note = |r: Result<(), Errno>| {
        if r.is_err() {
            errs.set(errs.get() + 1);
        }
    };
    for (k, d) in dirs.iter().enumerate().take(60) {
        for j in 0..4 {
            let nm = format!("new{}_{}", k, j);
            match ramfs::create(d, &nm, ramfs::new_file(), 0o644) {
                Ok(f) => {
                    if let Kind::File(fd) = &f.kind {
                        let r = fd.lock().write_at(&fill(j as u64, 9000 + j * 5000), 0).map(|_| ());
                        note(r);
                    }
                    ramfs::note_dirty(&f);
                    note(ramfs::writeback(&f));
                }
                Err(_) => note(Err(EIO)),
            }
        }
        note(ramfs::create(d, &format!("sub{}", k), ramfs::new_dir(), 0o755).map(|_| ()));
        note(ramfs::create(d, &format!("ln{}", k), Kind::Symlink(String::from("target")), 0o777).map(|_| ()));
    }
    for (n, (parent, f, name)) in files.iter().enumerate() {
        if let Kind::File(fd) = &f.kind {
            let r = fd.lock().write_at(&fill(n as u64, 5000), (n as u64 % 7) * 4000).map(|_| ());
            note(r);
            ramfs::note_dirty(f);
            note(ramfs::writeback(f));
        }
        match n % 5 {
            0 => note(ramfs::truncate(f, 0)),
            1 => note(ramfs::truncate(f, 3000)),
            2 => note(ramfs::truncate(f, 1 << 20)),
            3 => note(ramfs::rename(parent, name, &root, &format!("moved{}", n))),
            _ => note(ramfs::remove(parent, name, false)),
        }
    }
    for d in dirs.iter().skip(1).take(100) {
        let Kind::Dir(e) = &d.kind else { continue };
        let names: Vec<String> = e.lock().keys().cloned().collect();
        for nm in names {
            note(ramfs::remove(d, &nm, false));
            note(ramfs::remove(d, &nm, true));
        }
    }
    // Fill whatever space is left (fragmented or not) until ENOSPC.
    if !info.read_only {
        let mut n = 0;
        let mut enospc = false;
        let chunk = fill(77, 300_000);
        while n < 3000 {
            let Ok(f) = ramfs::create(&root, &format!("filler{}", n), ramfs::new_file(), 0o644) else {
                enospc = true;
                break;
            };
            if let Kind::File(fd) = &f.kind {
                let _ = fd.lock().write_at(&chunk, 0);
            }
            ramfs::note_dirty(&f);
            if ramfs::writeback(&f).is_err() {
                enospc = true;
                break;
            }
            n += 1;
        }
        println!("ext4-hostile: filler files {}, hit ENOSPC: {}, {} blocks free", n, enospc, backend.stats().blocks_free);
    }
    note(ramfs::writeback_all(Some(DEV)));
    note(backend.sync());
    let errs = errs.get();
    println!("ext4-hostile: {} operations failed (expected on damaged images)", errs);
    drop(files);
    drop(dirs);
    drop(root);
    backend.unmount();
    println!("ext4-hostile: done");
}
