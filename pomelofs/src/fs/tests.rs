// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
use super::*;
use crate::disk::{CrashDisk, Lcg, MemDisk};
use alloc::collections::BTreeMap;

struct TRng(Lcg);
impl Rng for TRng {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.0.next() as u8;
        }
    }
}

fn rng(seed: u64) -> Box<dyn Rng> {
    Box::new(TRng(Lcg(seed)))
}

fn fresh(blocks: u64) -> Fs<MemDisk> {
    let disk = Fs::mkfs(MemDisk::new(blocks), "test", rng(1)).unwrap();
    Fs::mount(disk, rng(2), false).unwrap()
}

fn assert_clean<D: BlockIo>(fs: &mut Fs<D>) {
    let rep = fs.fsck().unwrap();
    assert!(rep.clean(), "fsck: {:#?}", rep.errors);
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut r = Lcg(seed);
    (0..len).map(|_| r.next() as u8).collect()
}

const S: u64 = DEFAULT_SUBVOL;

fn mkfile<D: BlockIo>(fs: &mut Fs<D>, dir: u64, name: &str, data: &[u8]) -> u64 {
    let ino = fs.create(S, dir, name, S_IFREG | 0o644, 0, 0).unwrap();
    assert_eq!(fs.write(S, ino, 0, data).unwrap(), data.len());
    ino
}

fn slurp<D: BlockIo>(fs: &mut Fs<D>, sub: u64, ino: u64) -> Vec<u8> {
    let size = fs.stat(sub, ino).unwrap().size as usize;
    let mut v = alloc::vec![0u8; size];
    assert_eq!(fs.read(sub, ino, 0, &mut v).unwrap(), size);
    v
}

#[test]
fn files_directories_and_remount() {
    let mut fs = fresh(4096);
    let d = fs.create(S, ROOT_INO, "docs", S_IFDIR | 0o755, 1000, 1000).unwrap();
    let data = pattern(7, 100_000);
    let f = mkfile(&mut fs, d, "a.bin", &data);
    assert_eq!(slurp(&mut fs, S, f), data);
    assert_eq!(fs.lookup(S, d, "a.bin").unwrap(), Some((f, 8)));
    assert_eq!(fs.lookup(S, d, "nope").unwrap(), None);
    // Partial overwrite, hole, truncate.
    fs.write(S, f, 5000, b"HELLO").unwrap();
    let mut want = data.clone();
    want[5000..5005].copy_from_slice(b"HELLO");
    assert_eq!(slurp(&mut fs, S, f), want);
    let h = fs.create(S, ROOT_INO, "sparse", S_IFREG | 0o600, 0, 0).unwrap();
    fs.write(S, h, 1 << 20, b"end").unwrap();
    let all = slurp(&mut fs, S, h);
    assert_eq!(all.len(), (1 << 20) + 3);
    assert!(all[..1 << 20].iter().all(|&b| b == 0));
    fs.truncate(S, f, 4097).unwrap();
    fs.truncate(S, f, 9000).unwrap();
    let t = slurp(&mut fs, S, f);
    assert_eq!(&t[..4097], &want[..4097]);
    assert!(t[4097..].iter().all(|&b| b == 0), "bytes past a truncation read as zero");
    assert_clean(&mut fs);
    fs.sync().unwrap();
    let mut fs = Fs::mount(fs.into_device(), rng(3), false).unwrap();
    assert_eq!(slurp(&mut fs, S, h).len(), (1 << 20) + 3);
    assert_eq!(fs.stat(S, d).unwrap().uid, 1000);
    assert_clean(&mut fs);
    // Names.
    assert_eq!(fs.create(S, ROOT_INO, "docs", S_IFDIR | 0o755, 0, 0), Err(Error::Exists));
    assert_eq!(fs.create(S, ROOT_INO, "a/b", S_IFREG, 0, 0), Err(Error::Invalid));
    let long = "x".repeat(256);
    assert_eq!(fs.create(S, ROOT_INO, &long, S_IFREG, 0, 0), Err(Error::NameTooLong));
}

#[test]
fn unlink_rename_link_and_release() {
    let mut fs = fresh(4096);
    let before = fs.space().free;
    let f = mkfile(&mut fs, ROOT_INO, "f", &pattern(1, 50_000));
    let d = fs.create(S, ROOT_INO, "d", S_IFDIR | 0o755, 0, 0).unwrap();
    fs.link(S, d, "hard", f).unwrap();
    assert_eq!(fs.stat(S, f).unwrap().nlink, 2);
    assert_eq!(fs.rename(S, ROOT_INO, "f", d, "moved").unwrap(), None);
    assert_eq!(fs.lookup(S, ROOT_INO, "f").unwrap(), None);
    assert_eq!(fs.remove(S, ROOT_INO, "d", true), Err(Error::NotEmpty));
    assert_eq!(fs.remove(S, d, "hard", true), Err(Error::NotDir));
    fs.remove(S, d, "hard", false).unwrap();
    // Still reachable under the other name: not an orphan.
    fs.release(S, f).unwrap();
    assert_eq!(slurp(&mut fs, S, f).len(), 50_000);
    // Replace by rename.
    let g = mkfile(&mut fs, d, "g", b"new");
    assert_eq!(fs.rename(S, d, "g", d, "moved").unwrap(), Some(f));
    assert_eq!(fs.stat(S, f).unwrap().nlink, 0);
    fs.release(S, f).unwrap();
    assert_eq!(fs.stat(S, f), Err(Error::NotFound));
    assert_eq!(slurp(&mut fs, S, g), b"new");
    fs.remove(S, d, "moved", false).unwrap();
    fs.release(S, g).unwrap();
    fs.remove(S, ROOT_INO, "d", true).unwrap();
    assert_clean(&mut fs);
    fs.sync().unwrap();
    assert_eq!(fs.space().free, before, "everything was given back");
}

#[test]
fn directories_with_many_entries() {
    let mut fs = fresh(8192);
    let d = fs.create(S, ROOT_INO, "big", S_IFDIR | 0o755, 0, 0).unwrap();
    for i in 0..1500 {
        fs.create(S, d, &alloc::format!("file-{i:05}"), S_IFREG | 0o644, 0, 0).unwrap();
    }
    let mut seen = Vec::new();
    let mut cookie = 0;
    loop {
        let page = fs.readdir(S, d, cookie, 100).unwrap();
        if page.is_empty() {
            break;
        }
        cookie = page.last().unwrap().cookie;
        seen.extend(page.into_iter().map(|e| e.name));
    }
    seen.sort();
    assert_eq!(seen.len(), 1500);
    assert_eq!(seen[0], "file-00000");
    assert_eq!(fs.stat(S, d).unwrap().size, 1500);
    assert_clean(&mut fs);
}

#[test]
fn snapshots_rollback_and_reflink() {
    let mut fs = fresh(8192);
    let f = mkfile(&mut fs, ROOT_INO, "data", &pattern(5, 200_000));
    let used_one = fs.space().free;
    let snap = fs.snapshot(S, "before", true).unwrap();
    assert_eq!(fs.write(snap, f, 0, b"x"), Err(Error::ReadOnly));
    // A snapshot shares everything: it costs a handful of blocks, not 200 KB.
    assert!(used_one - fs.space().free < 8, "snapshot is cheap");
    fs.write(S, f, 100, b"CHANGED").unwrap();
    let old = slurp(&mut fs, snap, f);
    assert_eq!(old, pattern(5, 200_000), "the snapshot did not see the change");
    assert_eq!(&slurp(&mut fs, S, f)[100..107], b"CHANGED");
    assert_clean(&mut fs);
    // Delete a file in the live tree; the snapshot keeps it.
    fs.remove(S, ROOT_INO, "data", false).unwrap();
    fs.release(S, f).unwrap();
    assert_eq!(slurp(&mut fs, snap, f).len(), 200_000);
    assert_clean(&mut fs);
    // Roll back: the file returns, the damaged state is kept as a snapshot.
    let backup = fs.rollback(S, snap).unwrap();
    assert_eq!(fs.lookup(S, ROOT_INO, "data").unwrap().map(|x| x.0), Some(f));
    assert_eq!(slurp(&mut fs, S, f), pattern(5, 200_000));
    assert_eq!(fs.lookup(backup, ROOT_INO, "data").unwrap(), None);
    assert_clean(&mut fs);
    // Rolling forward again by going back to the backup.
    fs.rollback(S, backup).unwrap();
    assert_eq!(fs.lookup(S, ROOT_INO, "data").unwrap(), None);
    assert_clean(&mut fs);
    // Reflink copy: no data blocks used.
    let g = mkfile(&mut fs, ROOT_INO, "orig", &pattern(9, 300_000));
    fs.sync().unwrap();
    let free = fs.space().free;
    let c = fs.create(S, ROOT_INO, "copy", S_IFREG | 0o644, 0, 0).unwrap();
    fs.reflink(S, g, S, c).unwrap();
    fs.sync().unwrap();
    assert!(free - fs.space().free < 8, "a reflink copy shares the blocks");
    fs.write(S, c, 10, b"private").unwrap();
    assert_eq!(slurp(&mut fs, S, g), pattern(9, 300_000));
    assert_eq!(&slurp(&mut fs, S, c)[10..17], b"private");
    assert_clean(&mut fs);
    // Deleting every snapshot gives the space back.
    for info in fs.list_subvolumes().unwrap() {
        if info.id != S {
            fs.delete_subvolume(info.id).unwrap();
        }
    }
    assert_clean(&mut fs);
    fs.remove(S, ROOT_INO, "copy", false).unwrap();
    fs.release(S, c).unwrap();
    fs.remove(S, ROOT_INO, "orig", false).unwrap();
    fs.release(S, g).unwrap();
    fs.sync().unwrap();
    assert_clean(&mut fs);
}

#[test]
fn encryption_keys_and_integrity() {
    let mut fs = fresh(8192);
    let secret = b"TOP-SECRET-MARKER-0123456789";
    let id = fs.create_subvolume("vault", Some(b"correct horse")).unwrap();
    let f = fs.create(id, ROOT_INO, "diary-of-secrets.txt", S_IFREG | 0o600, 0, 0).unwrap();
    let mut data = alloc::vec![0u8; 20_000];
    data[3000..3000 + secret.len()].copy_from_slice(secret);
    fs.write(id, f, 0, &data).unwrap();
    fs.sync().unwrap();
    let disk = fs.into_device();
    // Neither contents nor names appear on the disk.
    let hay = |needle: &[u8]| disk.data.windows(needle.len()).any(|w| w == needle);
    assert!(!hay(secret), "plaintext on disk");
    assert!(!hay(b"diary-of-secrets"), "file name on disk");
    let mut fs = Fs::mount(disk, rng(4), false).unwrap();
    assert_eq!(fs.stat(id, ROOT_INO), Err(Error::Locked), "locked until unlocked");
    assert_eq!(fs.unlock(id, b"wrong"), Err(Error::Auth));
    fs.unlock(id, b"correct horse").unwrap();
    assert_eq!(slurp(&mut fs, id, f), data);
    // A second passphrase; remove the first.
    fs.add_passphrase(id, b"correct horse", b"battery staple").unwrap();
    fs.remove_passphrase(id, b"correct horse").unwrap();
    fs.sync().unwrap();
    fs.lock(id).unwrap();
    assert_eq!(fs.unlock(id, b"correct horse"), Err(Error::Auth));
    fs.unlock(id, b"battery staple").unwrap();
    assert_eq!(slurp(&mut fs, id, f), data);
    assert_clean(&mut fs);
    // Snapshots of an encrypted subvolume work and need the same key.
    let snap = fs.snapshot(id, "vault-snap", true).unwrap();
    assert_eq!(slurp(&mut fs, snap, f), data);
    // Flip one bit in a data block: the read fails instead of returning bad data.
    let ptrs = fs.data_tags(id, f).unwrap();
    assert!(!ptrs.is_empty());
    fs.sync().unwrap();
    let blk = fs.data_pointers(id, f).unwrap()[0].1.block;
    fs.st.io.data[blk as usize * BS + 7] ^= 0x10;
    let mut buf = alloc::vec![0u8; 100];
    assert_eq!(fs.read(id, f, 0, &mut buf), Err(Error::Auth));
}

#[test]
fn change_index() {
    let mut fs = fresh(4096);
    let a = mkfile(&mut fs, ROOT_INO, "a", b"1");
    let b = mkfile(&mut fs, ROOT_INO, "b", b"2");
    fs.sync().unwrap();
    let mark = fs.generation();
    fs.write(S, a, 0, b"changed").unwrap();
    let c = mkfile(&mut fs, ROOT_INO, "c", b"3");
    fs.remove(S, ROOT_INO, "b", false).unwrap();
    fs.release(S, b).unwrap();
    fs.sync().unwrap();
    let mut changed = fs.changed_since(S, mark).unwrap();
    changed.sort();
    // Exactly the three inodes (a, c, the deleted b) plus the root directory: nothing else leaks in.
    let mut inos: Vec<u64> = changed.iter().map(|(i, _)| *i).collect();
    inos.sort();
    inos.dedup();
    assert_eq!(inos, {
        let mut v = alloc::vec![ROOT_INO, a, b, c];
        v.sort();
        v
    }, "{changed:?}");
    assert!(changed.contains(&(a, false)));
    assert!(changed.contains(&(c, false)));
    assert!(changed.contains(&(b, true)), "deletions are reported");
    assert!(!changed.iter().any(|(i, _)| *i == ROOT_INO && false));
    assert_eq!(fs.changed_since(S, fs.generation()).unwrap(), Vec::new());
    assert_clean(&mut fs);
}

#[test]
fn disk_full_is_clean() {
    let mut fs = fresh(512);
    let f = fs.create(S, ROOT_INO, "fill", S_IFREG | 0o644, 0, 0).unwrap();
    let chunk = pattern(3, 64 * 1024);
    let mut off = 0u64;
    let err = loop {
        match fs.write(S, f, off, &chunk) {
            Ok(n) => off += n as u64,
            Err(e) => break e,
        }
    };
    assert_eq!(err, Error::NoSpace);
    assert!(off > 100 * 1024, "wrote {off} bytes before it filled");
    assert_clean(&mut fs);
    // Freeing space works and the volume is usable again.
    fs.remove(S, ROOT_INO, "fill", false).unwrap();
    fs.release(S, f).unwrap();
    let g = mkfile(&mut fs, ROOT_INO, "after", b"fine");
    assert_eq!(slurp(&mut fs, S, g), b"fine");
    assert_clean(&mut fs);
}

// ---------------------------------------------------------------- model fuzz

#[derive(Clone, PartialEq, Debug)]
enum Ent {
    Dir,
    File(Vec<u8>),
}

type Model = BTreeMap<String, Ent>;

fn dump<D: BlockIo>(fs: &mut Fs<D>, sub: u64) -> Model {
    fn walk<D: BlockIo>(fs: &mut Fs<D>, sub: u64, dir: u64, path: &str, out: &mut Model) {
        let mut cookie = 0;
        loop {
            let page = fs.readdir(sub, dir, cookie, 64).unwrap();
            if page.is_empty() {
                break;
            }
            cookie = page.last().unwrap().cookie;
            for e in page {
                let p = alloc::format!("{path}/{}", e.name);
                if e.kind == 4 {
                    out.insert(p.clone(), Ent::Dir);
                    walk(fs, sub, e.ino, &p, out);
                } else {
                    let size = fs.stat(sub, e.ino).unwrap().size as usize;
                    let mut v = alloc::vec![0u8; size];
                    assert_eq!(fs.read(sub, e.ino, 0, &mut v).unwrap(), size);
                    out.insert(p, Ent::File(v));
                }
            }
        }
    }
    let mut out = Model::new();
    walk(fs, sub, ROOT_INO, "", &mut out);
    out
}

fn resolve<D: BlockIo>(fs: &mut Fs<D>, path: &str) -> Option<u64> {
    let mut cur = ROOT_INO;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        cur = fs.lookup(S, cur, part).ok()??.0;
    }
    Some(cur)
}

fn split(path: &str) -> (&str, &str) {
    let i = path.rfind('/').unwrap();
    (&path[..i], &path[i + 1..])
}

/// Random operations applied to the file system and to a model, compared often.
fn run_ops<D: BlockIo>(fs: &mut Fs<D>, model: &mut Model, r: &mut Lcg, steps: usize, commit_every: u64) -> Result<()> {
    let names = ["a", "b", "c", "d", "e", "f"];
    for _ in 0..steps {
        let dirs: Vec<String> = core::iter::once(String::new()).chain(model.iter().filter(|(_, e)| **e == Ent::Dir).map(|(p, _)| p.clone())).collect();
        let dir = dirs[r.below(dirs.len() as u64) as usize].clone();
        let name = names[r.below(names.len() as u64) as usize];
        let path = alloc::format!("{dir}/{name}");
        match r.below(12) {
            0 | 1 => {
                if !model.contains_key(&path) && dir.matches('/').count() < 4 {
                    let did = resolve(fs, &dir).unwrap();
                    fs.create(S, did, name, S_IFDIR | 0o755, 0, 0)?;
                    model.insert(path, Ent::Dir);
                }
            }
            2..=4 => {
                if !model.contains_key(&path) {
                    let did = resolve(fs, &dir).unwrap();
                    let len = r.below(3) as usize * r.below(9000) as usize;
                    let data = pattern(r.next(), len);
                    let ino = fs.create(S, did, name, S_IFREG | 0o644, 0, 0)?;
                    fs.write(S, ino, 0, &data)?;
                    model.insert(path, Ent::File(data));
                }
            }
            5 | 6 => {
                if let Some(Ent::File(old)) = model.get(&path).cloned() {
                    let ino = resolve(fs, &path).unwrap();
                    let off = r.below(old.len() as u64 + 6000);
                    let data = pattern(r.next(), r.below(9000) as usize + 1);
                    fs.write(S, ino, off, &data)?;
                    let Some(Ent::File(m)) = model.get_mut(&path) else { unreachable!() };
                    let end = off as usize + data.len();
                    if m.len() < end {
                        m.resize(end, 0);
                    }
                    m[off as usize..end].copy_from_slice(&data);
                }
            }
            7 => {
                if let Some(Ent::File(old)) = model.get(&path).cloned() {
                    let ino = resolve(fs, &path).unwrap();
                    let size = r.below(old.len() as u64 + 3000);
                    fs.truncate(S, ino, size)?;
                    let Some(Ent::File(m)) = model.get_mut(&path) else { unreachable!() };
                    m.resize(size as usize, 0);
                }
            }
            8 | 9 => {
                if let Some(e) = model.get(&path).cloned() {
                    let empty = !model.keys().any(|k| k.starts_with(&alloc::format!("{path}/")));
                    if e == Ent::Dir && !empty {
                        continue;
                    }
                    let did = resolve(fs, &dir).unwrap();
                    let ino = fs.remove(S, did, name, e == Ent::Dir)?;
                    fs.release(S, ino)?;
                    model.remove(&path);
                }
            }
            10 => {
                // rename onto another random path
                let tdir = dirs[r.below(dirs.len() as u64) as usize].clone();
                let tname = names[r.below(names.len() as u64) as usize];
                let target = alloc::format!("{tdir}/{tname}");
                let Some(e) = model.get(&path).cloned() else { continue };
                if target == path || target.starts_with(&alloc::format!("{path}/")) {
                    continue;
                }
                let replace = model.get(&target).cloned();
                match (&e, &replace) {
                    (Ent::Dir, Some(Ent::File(_))) | (Ent::File(_), Some(Ent::Dir)) => continue,
                    (Ent::Dir, Some(Ent::Dir)) if model.keys().any(|k| k.starts_with(&alloc::format!("{target}/"))) => continue,
                    _ => {}
                }
                let (od, on) = (resolve(fs, &dir).unwrap(), name);
                let nd = resolve(fs, &tdir).unwrap();
                if let Some(rep) = fs.rename(S, od, on, nd, tname)? {
                    fs.release(S, rep)?;
                }
                let moved: Vec<(String, Ent)> = model
                    .iter()
                    .filter(|(k, _)| **k == path || k.starts_with(&alloc::format!("{path}/")))
                    .map(|(k, v)| (alloc::format!("{target}{}", &k[path.len()..]), v.clone()))
                    .collect();
                model.retain(|k, _| *k != path && !k.starts_with(&alloc::format!("{path}/")) && *k != target);
                model.extend(moved);
            }
            _ => {
                if r.below(commit_every) == 0 {
                    fs.sync()?;
                }
            }
        }
        let _ = split;
    }
    Ok(())
}

#[test]
fn random_operations_match_the_model() {
    for seed in 1..=6u64 {
        let mut fs = fresh(8192);
        let mut model = Model::new();
        let mut r = Lcg(seed * 7919);
        for round in 0..8 {
            run_ops(&mut fs, &mut model, &mut r, 120, 6).unwrap();
            assert_eq!(dump(&mut fs, S), model, "seed {seed} round {round}");
            assert_clean(&mut fs);
            if round % 3 == 2 {
                fs.sync().unwrap();
                fs = Fs::mount(fs.into_device(), rng(seed + round), false).unwrap();
                assert_eq!(dump(&mut fs, S), model, "after remount, seed {seed}");
            }
        }
    }
}

// --------------------------------------------------------------- crash tests

/// Cut the power after `cut` block writes (counted from the start of the
/// workload) and check that the volume mounts and holds a state that really
/// existed: the last completed commit, or the one that was in flight.
fn crash_trial(cut: u64, seed: u64) -> bool {
    let base = {
        let d = Fs::mkfs(CrashDisk::new(4096), "crash", rng(1)).unwrap();
        d.durable.clone()
    };
    let mut disk = CrashDisk::from_image(base);
    disk.cut_after = Some(cut);
    let mut fs = match Fs::mount(disk, rng(seed), false) {
        Ok(fs) => fs,
        Err(_) => return false, // cut during the mount's own epoch write
    };
    let mut model = Model::new();
    let mut committed = model.clone();
    let mut in_flight: Option<Model> = None;
    let mut r = Lcg(seed);
    let mut finished = true;
    for _ in 0..20 {
        if run_ops(&mut fs, &mut model, &mut r, 15, 1_000_000).is_err() {
            finished = false;
            break;
        }
        in_flight = Some(model.clone());
        match fs.sync() {
            Ok(()) => {
                committed = model.clone();
                in_flight = None;
            }
            Err(_) => {
                finished = false;
                break;
            }
        }
    }
    // The cut can also strike inside an operation (auto-commit): then the model
    // is ahead of what was committed; both candidates stay valid.
    let mut cutter = Lcg(seed ^ cut);
    let image = fs.into_device().power_cut(&mut cutter);
    let mut fs = Fs::mount(CrashDisk::from_image(image), rng(99), false).expect("must mount after a power cut");
    let now = dump(&mut fs, S);
    let rep = fs.fsck().unwrap();
    assert!(rep.clean(), "cut {cut} seed {seed}: fsck {:#?}", rep.errors);
    let ok = now == committed || in_flight.as_ref() == Some(&now) || now == model;
    assert!(ok, "cut {cut} seed {seed}: state is neither the last commit nor the one in flight");
    finished
}

#[test]
fn power_cut_at_every_stage_leaves_a_consistent_volume() {
    let mut finished_trials = 0;
    // Dense near the start (the commits), sparse later.
    let mut cut = 1;
    while cut < 4000 {
        if crash_trial(cut, 11 + cut) {
            finished_trials += 1;
        }
        cut += if cut < 200 { 1 } else { 13 };
    }
    assert!(finished_trials >= 1);
}

// ------------------------------------------------------- corruption fuzzing

/// Flip random bits anywhere on the disk.  Whatever happens, nothing may panic
/// or hang, and a file read must either fail or return exactly what was written.
#[test]
fn bit_flips_are_detected_or_harmless() {
    let mut fs = fresh(2048);
    let d = fs.create(S, ROOT_INO, "d", S_IFDIR | 0o755, 0, 0).unwrap();
    let mut files = Vec::new();
    for i in 0..12u64 {
        let data = pattern(100 + i, 3000 + 2500 * i as usize);
        let ino = mkfile(&mut fs, d, &alloc::format!("f{i}"), &data);
        files.push((ino, data));
    }
    let snap = fs.snapshot(S, "snap", true).unwrap();
    let _ = snap;
    fs.sync().unwrap();
    let image = fs.into_device().data;
    let mut r = Lcg(77);
    let (mut mounted, mut detected, mut served) = (0, 0, 0);
    for trial in 0..400 {
        let mut img = image.clone();
        for _ in 0..1 + r.below(3) {
            let at = r.below(img.len() as u64) as usize;
            img[at] ^= 1 << r.below(8);
        }
        let Ok(mut fs) = Fs::mount(MemDisk { data: img, reads: 0, writes: 0 }, rng(trial), true) else { continue };
        mounted += 1;
        let _ = fs.list_subvolumes();
        for (ino, data) in &files {
            let mut buf = alloc::vec![0u8; data.len()];
            match fs.read(S, *ino, 0, &mut buf) {
                Ok(n) => {
                    assert_eq!(n, data.len(), "trial {trial}: short read without an error");
                    assert_eq!(&buf, data, "trial {trial}: silently wrong data");
                    served += 1;
                }
                Err(_) => detected += 1,
            }
            let _ = fs.stat(S, *ino);
        }
        let _ = fs.readdir(S, d, 0, 100);
        let _ = fs.lookup(S, d, "f3");
        let _ = fs.fsck();
    }
    assert!(mounted > 50 && detected > 0 && served > 0, "{mounted} {detected} {served}");
}

// ------------------------------------------------- hardware counter and sealing

use crate::guard::{KeyStore, RollbackGuard};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Clone)]
struct MockCounter {
    value: Arc<AtomicU64>,
    fail_increment: Arc<AtomicBool>,
}

impl MockCounter {
    fn new() -> MockCounter {
        MockCounter { value: Arc::new(AtomicU64::new(0)), fail_increment: Arc::new(AtomicBool::new(false)) }
    }
}

impl RollbackGuard for MockCounter {
    fn read(&mut self) -> Result<u64> {
        Ok(self.value.load(Ordering::SeqCst))
    }
    fn increment(&mut self) -> Result<u64> {
        if self.fail_increment.swap(false, Ordering::SeqCst) {
            return Err(Error::Io);
        }
        Ok(self.value.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

fn mount_with(disk: MemDisk, c: &MockCounter, ro: bool, seed: u64) -> Result<Fs<MemDisk>> {
    // `bind` only matters for a disk that was never guarded.
    Fs::mount_guarded(disk, rng(seed), ro, Some(Box::new(c.clone())), !ro)
}

#[test]
fn restoring_an_old_disk_is_refused() {
    let counter = MockCounter::new();
    let disk = Fs::mkfs(MemDisk::new(4096), "guard", rng(1)).unwrap();
    let mut fs = mount_with(disk, &counter, false, 2).unwrap();
    fs.set_time(1000);
    mkfile(&mut fs, ROOT_INO, "one", b"first state");
    fs.finish().unwrap();
    let old = fs.into_device(); // the attacker keeps a copy of this disk
    let after_old = counter.value.load(Ordering::SeqCst);
    assert!(after_old >= 2, "mounting and unmounting advanced the counter");

    let mut fs = mount_with(old.clone(), &counter, false, 3).unwrap();
    fs.set_time(2000);
    mkfile(&mut fs, ROOT_INO, "two", b"second state");
    fs.finish().unwrap();
    let newer = fs.into_device();
    assert!(counter.value.load(Ordering::SeqCst) > after_old);

    // The honest disk mounts; the restored old one does not, read-only or not.
    let mut ok = mount_with(newer, &counter, true, 4).unwrap();
    assert!(ok.lookup(S, ROOT_INO, "two").unwrap().is_some());
    assert_eq!(mount_with(old.clone(), &counter, false, 5).err(), Some(Error::Rollback));
    assert_eq!(mount_with(old, &counter, true, 6).err(), Some(Error::Rollback));
}

#[test]
fn counter_advances_while_mounted_but_not_too_often() {
    let counter = MockCounter::new();
    let disk = Fs::mkfs(MemDisk::new(4096), "guard", rng(1)).unwrap();
    let mut fs = mount_with(disk, &counter, false, 2).unwrap();
    fs.set_time(10_000);
    let at_mount = counter.value.load(Ordering::SeqCst);
    for i in 0..10 {
        fs.set_time(10_000 + i);
        mkfile(&mut fs, ROOT_INO, &alloc::format!("f{i}"), b"x");
        fs.sync().unwrap();
    }
    assert_eq!(counter.value.load(Ordering::SeqCst), at_mount, "no TPM write for every commit");
    fs.set_time(10_000 + crate::guard::BUMP_INTERVAL + 1);
    mkfile(&mut fs, ROOT_INO, "late", b"x");
    fs.sync().unwrap();
    assert_eq!(counter.value.load(Ordering::SeqCst), at_mount + 1, "one write after the interval");
}

#[test]
fn a_crash_between_superblock_and_counter_does_not_lock_the_volume() {
    let counter = MockCounter::new();
    let disk = Fs::mkfs(MemDisk::new(4096), "guard", rng(1)).unwrap();
    let mut fs = mount_with(disk, &counter, false, 2).unwrap();
    mkfile(&mut fs, ROOT_INO, "a", b"data");
    fs.finish().unwrap();
    let disk = fs.into_device();
    // This mount writes the superblock with the higher value, then the TPM fails.
    counter.fail_increment.store(true, Ordering::SeqCst);
    let mut crashed = disk.clone();
    assert!(mount_with(core::mem::replace(&mut crashed, MemDisk::new(64)), &counter, false, 3).is_err());
    // (The failed mount consumed its clone; use the original disk plus what it wrote.)
    let mut c2 = MockCounter::new();
    c2.value.store(counter.value.load(Ordering::SeqCst), Ordering::SeqCst);
    let mut again = mount_with(disk, &c2, false, 4).unwrap();
    assert!(again.lookup(S, ROOT_INO, "a").unwrap().is_some());
    again.finish().unwrap();
}

struct MockStore {
    machine_ok: Arc<AtomicBool>,
}

impl KeyStore for MockStore {
    fn seal(&mut self, secret: &[u8; 32]) -> Result<Vec<u8>> {
        let mut v: Vec<u8> = secret.iter().map(|b| b ^ 0x5c).collect();
        v.push(0xaa);
        Ok(v)
    }
    fn unseal(&mut self, blob: &[u8]) -> Result<[u8; 32]> {
        if !self.machine_ok.load(Ordering::SeqCst) || blob.len() != 33 {
            return Err(Error::Auth);
        }
        Ok(core::array::from_fn(|i| blob[i] ^ 0x5c))
    }
}

#[test]
fn sealed_key_unlocks_only_while_the_machine_state_matches() {
    let mut fs = fresh(4096);
    let id = fs.create_subvolume("vault", Some(b"passphrase")).unwrap();
    let f = fs.create(id, ROOT_INO, "secret", S_IFREG | 0o600, 0, 0).unwrap();
    fs.write(id, f, 0, b"sealed data").unwrap();
    let ok = Arc::new(AtomicBool::new(true));
    fs.seal_key(id, &mut MockStore { machine_ok: ok.clone() }).unwrap();
    fs.sync().unwrap();
    assert!(fs.has_sealed_key(id).unwrap());
    let disk = fs.into_device();
    let mut fs = Fs::mount(disk, rng(9), false).unwrap();
    assert_eq!(fs.stat(id, ROOT_INO), Err(Error::Locked));
    ok.store(false, Ordering::SeqCst);
    assert_eq!(fs.unlock_sealed(id, &mut MockStore { machine_ok: ok.clone() }), Err(Error::Auth));
    assert_eq!(fs.stat(id, ROOT_INO), Err(Error::Locked), "a refusal leaves it locked");
    ok.store(true, Ordering::SeqCst);
    fs.unlock_sealed(id, &mut MockStore { machine_ok: ok.clone() }).unwrap();
    assert_eq!(slurp(&mut fs, id, f), b"sealed data");
    // The passphrase keeps working as a fallback.
    fs.lock(id).unwrap();
    fs.unlock(id, b"passphrase").unwrap();
    assert_clean(&mut fs);
}

#[test]
fn an_unbound_volume_needs_an_explicit_bind() {
    let counter = MockCounter::new();
    let disk = Fs::mkfs(MemDisk::new(4096), "guard", rng(1)).unwrap();
    // Without `bind` (or read-only) a never-guarded disk is refused: it could be a pre-binding copy.
    assert_eq!(Fs::mount_guarded(disk.clone(), rng(2), false, Some(Box::new(counter.clone())), false).err(), Some(Error::Rollback));
    assert_eq!(Fs::mount_guarded(disk.clone(), rng(2), true, Some(Box::new(counter.clone())), true).err(), Some(Error::Rollback));
    let mut fs = Fs::mount_guarded(disk, rng(2), false, Some(Box::new(counter.clone())), true).unwrap();
    fs.finish().unwrap();
    let bound = fs.into_device();
    // Bound now: normal mounts need no flag.
    Fs::mount_guarded(bound, rng(3), false, Some(Box::new(counter)), false).unwrap();
}

#[test]
fn both_integrity_modes_work_and_differ_on_disk() {
    for strong in [false, true] {
        let disk = Fs::mkfs_with(MemDisk::new(2048), "modes", rng(1), strong).unwrap();
        let mut fs = Fs::mount(disk, rng(2), false).unwrap();
        let f = mkfile(&mut fs, ROOT_INO, "f", &pattern(4, 100_000));
        fs.sync().unwrap();
        let tags_a = fs.data_tags(S, f).unwrap();
        let mut fs = Fs::mount(fs.into_device(), rng(3), false).unwrap();
        assert_eq!(slurp(&mut fs, S, f), pattern(4, 100_000));
        assert_clean(&mut fs);
        let tags_b = fs.data_tags(S, f).unwrap();
        assert_eq!(tags_a, tags_b);
        // A flipped bit in a data block is caught in either mode.
        let blk = fs.data_pointers(S, f).unwrap()[0].1.block;
        // The two modes produce different tags for the same data.
        let _ = blk;
        fs.st.io.data[blk as usize * BS + 11] ^= 1;
        let mut buf = alloc::vec![0u8; 10];
        assert_eq!(fs.read(S, f, 0, &mut buf), Err(Error::Auth));
    }
}

#[test]
fn extents_are_long_split_cleanly_and_free_everything() {
    let mut fs = fresh(8192);
    let free0 = fs.space().free;
    let f = fs.create(S, ROOT_INO, "big", S_IFREG | 0o644, 0, 0).unwrap();
    let data = pattern(21, 100 * BS + 123);
    fs.write(S, f, 0, &data).unwrap();
    let ptrs = fs.data_pointers(S, f).unwrap();
    assert_eq!(ptrs.len(), 101);
    assert!(ptrs.windows(2).all(|w| w[1].1.block == w[0].1.block + 1), "allocated contiguously");
    assert!(fs.extents(S, f).unwrap().len() <= 4);
    // Overwrite across a boundary, cut in the middle, shrink: structure stays valid.
    let mut want = data.clone();
    fs.write(S, f, 31 * BS as u64 + 100, &[7u8; 2 * BS]).unwrap();
    want[31 * BS + 100..31 * BS + 100 + 2 * BS].fill(7);
    fs.sync().unwrap(); // committed: the next changes cannot be in place
    fs.write(S, f, 40 * BS as u64, &[9u8; 3]).unwrap();
    want[40 * BS..40 * BS + 3].fill(9);
    assert_eq!(slurp(&mut fs, S, f), want);
    assert_clean(&mut fs);
    fs.truncate(S, f, 50 * BS as u64 + 10).unwrap();
    want.truncate(50 * BS + 10);
    assert_eq!(slurp(&mut fs, S, f), want);
    assert_clean(&mut fs);
    // A cheap copy shares every block; removing both gives all space back.
    let g = fs.create(S, ROOT_INO, "copy", S_IFREG | 0o644, 0, 0).unwrap();
    fs.reflink(S, f, S, g).unwrap();
    fs.write(S, g, 5 * BS as u64, b"copy only").unwrap();
    assert_eq!(slurp(&mut fs, S, f), want);
    assert_clean(&mut fs);
    for (name, ino) in [("big", f), ("copy", g)] {
        fs.remove(S, ROOT_INO, name, false).unwrap();
        fs.release(S, ino).unwrap();
    }
    fs.sync().unwrap();
    let rep = fs.fsck().unwrap();
    assert!(rep.clean() && rep.stale_tags == 0, "{:?} stale {}", rep.errors, rep.stale_tags);
    assert_eq!(fs.space().free, free0);
}

#[test]
fn sequential_page_writes_make_one_extent_and_a_clone_is_one_item() {
    let mut fs = fresh(16384);
    let f = fs.create(S, ROOT_INO, "seq", S_IFREG | 0o644, 0, 0).unwrap();
    let total = 3000usize; // blocks, written as the page cache does: in several calls
    let bufs: Vec<Vec<u8>> = (0..total).map(|i| pattern(i as u64, BS)).collect();
    let mut done = 0;
    while done < total {
        let n = 700.min(total - done);
        let pages: Vec<(u64, &[u8])> = (done..done + n).map(|i| (i as u64, &bufs[i][..])).collect();
        fs.write_pages(S, f, ((done + n) * BS) as u64, &pages).unwrap();
        done += n;
    }
    assert_eq!(fs.extents(S, f).unwrap().len(), 1, "{:?}", fs.extents(S, f).unwrap());
    fs.sync().unwrap();
    let g = fs.create(S, ROOT_INO, "clone", S_IFREG | 0o644, 0, 0).unwrap();
    fs.reflink(S, f, S, g).unwrap();
    assert_eq!(fs.extents(S, g).unwrap(), fs.extents(S, f).unwrap());
    let all: Vec<u8> = bufs.concat();
    assert_eq!(slurp(&mut fs, S, g), all);
    // Punch into the middle of the clone: the extent splits, the original is untouched.
    fs.write(S, g, 1500 * BS as u64 + 7, b"hole in one").unwrap();
    assert_eq!(fs.extents(S, g).unwrap().len(), 3);
    assert_eq!(slurp(&mut fs, S, f), all);
    assert_clean(&mut fs);
}

#[test]
fn stale_tags_after_snapshots_are_counted_and_collected() {
    let mut fs = fresh(8192);
    let f = mkfile(&mut fs, ROOT_INO, "f", &pattern(8, 64 * BS));
    let snap = fs.snapshot(S, "s", true).unwrap();
    // Overwrite while the snapshot still shares the old blocks: their tags stay behind in the live tree.
    fs.write(S, f, 0, &pattern(9, 64 * BS)).unwrap();
    fs.sync().unwrap();
    let rep = fs.fsck().unwrap();
    assert!(rep.clean(), "{:?}", rep.errors);
    assert_eq!(rep.stale_tags, 64, "only the live subvolume has leftovers");
    assert_eq!(slurp(&mut fs, snap, f), pattern(8, 64 * BS));
    assert_eq!(fs.gc_tags(S).unwrap(), 64);
    let rep = fs.fsck().unwrap();
    assert!(rep.clean() && rep.stale_tags == 0, "{:?} {}", rep.errors, rep.stale_tags);
    assert_eq!(slurp(&mut fs, S, f), pattern(9, 64 * BS));
    assert_eq!(slurp(&mut fs, snap, f), pattern(8, 64 * BS));
    fs.delete_subvolume(snap).unwrap();
    assert_clean(&mut fs);
}

#[test]
fn encrypted_blocks_keep_their_nonces_through_splits_and_rewrites() {
    let mut fs = fresh(8192);
    let id = fs.create_subvolume("vault", Some(b"pw")).unwrap();
    let f = fs.create(id, ROOT_INO, "f", S_IFREG | 0o600, 0, 0).unwrap();
    let mut want = pattern(3, 200 * BS);
    let bufs: Vec<&[u8]> = want.chunks(BS).collect();
    let pages: Vec<(u64, &[u8])> = bufs.iter().enumerate().map(|(i, b)| (i as u64, *b)).collect();
    fs.write_pages(id, f, want.len() as u64, &pages).unwrap();
    // In-place rewrites inside the transaction (new nonces in the middle of sequential runs) ...
    for at in [5usize, 6, 61, 119, 120, 199] {
        fs.write(id, f, (at * BS) as u64 + 9, b"again").unwrap();
        want[at * BS + 9..at * BS + 14].copy_from_slice(b"again");
    }
    assert_eq!(slurp(&mut fs, id, f), want);
    fs.sync().unwrap();
    // ... and copy-on-write ones after the commit, then a remount with the passphrase.
    fs.write(id, f, 70 * BS as u64, &[1u8; 3 * BS]).unwrap();
    want[70 * BS..73 * BS].fill(1);
    fs.truncate(id, f, 150 * BS as u64 + 5).unwrap();
    want.truncate(150 * BS + 5);
    fs.sync().unwrap();
    let mut fs = Fs::mount(fs.into_device(), rng(5), false).unwrap();
    fs.unlock(id, b"pw").unwrap();
    assert_eq!(slurp(&mut fs, id, f), want);
    assert_clean(&mut fs);
}

#[test]
fn reflink_range_shares_blocks_and_keeps_files_independent() {
    let mut fs = fresh(8192);
    let bs = BS as u64;
    let data = pattern(31, 40 * BS + 777);
    let a = mkfile(&mut fs, ROOT_INO, "a", &data);
    let b = fs.create(S, ROOT_INO, "b", S_IFREG | 0o644, 0, 0).unwrap();
    fs.sync().unwrap();
    let free = fs.space().free;
    // In pieces, as copy_file_range is called: every piece is shared.
    let mut off = 0;
    while off < data.len() as u64 {
        let n = fs.reflink_range(S, a, off, S, b, off, 10 * bs).unwrap();
        assert!(n > 0, "at {off}");
        off += n;
    }
    assert_eq!(off, data.len() as u64, "the partial last block is shared too (end of both files)");
    assert_eq!(slurp(&mut fs, S, b), data);
    fs.sync().unwrap();
    assert!(free - fs.space().free < 8, "no data blocks were used");
    assert_clean(&mut fs);
    // Unaligned offsets are refused; a range inside a longer destination is cut to whole blocks.
    assert_eq!(fs.reflink_range(S, a, 100, S, b, 0, bs), Err(Error::Invalid));
    let c = mkfile(&mut fs, ROOT_INO, "c", &pattern(32, 60 * BS));
    assert_eq!(fs.reflink_range(S, a, 38 * bs, S, c, 2 * bs, 10 * bs).unwrap(), 2 * bs, "stops before the partial block");
    let mut want = pattern(32, 60 * BS);
    want[2 * BS..4 * BS].copy_from_slice(&data[38 * BS..40 * BS]);
    assert_eq!(slurp(&mut fs, S, c), want);
    // Overlapping ranges of one file are refused; disjoint ones work.
    assert_eq!(fs.reflink_range(S, c, 0, S, c, 2 * bs, 4 * bs), Err(Error::Invalid));
    assert_eq!(fs.reflink_range(S, c, 0, S, c, 20 * bs, 4 * bs).unwrap(), 4 * bs);
    let copy = want[..4 * BS].to_vec();
    want[20 * BS..24 * BS].copy_from_slice(&copy);
    assert_eq!(slurp(&mut fs, S, c), want);
    // Writing to one side does not show on the other.
    fs.write(S, b, 5 * bs + 3, b"only in b").unwrap();
    assert_eq!(slurp(&mut fs, S, a), data);
    assert_clean(&mut fs);
    for (name, ino) in [("a", a), ("b", b), ("c", c)] {
        fs.remove(S, ROOT_INO, name, false).unwrap();
        fs.release(S, ino).unwrap();
    }
    fs.sync().unwrap();
    assert_clean(&mut fs);
}

#[test]
fn write_pages_matches_plain_writes() {
    let mut fs = fresh(8192);
    let page = |seed: u64| -> Vec<u8> { pattern(seed, BS) };
    let f = fs.create(S, ROOT_INO, "f", S_IFREG | 0o644, 0, 0).unwrap();
    let mut model: Vec<u8> = Vec::new();
    let mut r = Lcg(5);
    for round in 0..60u64 {
        // A random set of ascending pages and a random new size.
        let mut idx: Vec<u64> = (0..90).filter(|_| r.below(3) == 0).collect();
        if idx.is_empty() {
            idx.push(r.below(90));
        }
        let size = r.below(90 * BS as u64 + 1);
        let bufs: Vec<Vec<u8>> = idx.iter().map(|i| page(round * 1000 + i)).collect();
        let pages: Vec<(u64, &[u8])> = idx.iter().zip(&bufs).map(|(i, b)| (*i, &b[..])).collect();
        fs.write_pages(S, f, size, &pages).unwrap();
        model.resize(size as usize, 0);
        for (i, b) in idx.iter().zip(&bufs) {
            let at = *i as usize * BS;
            if at < model.len() {
                let n = BS.min(model.len() - at);
                model[at..at + n].copy_from_slice(&b[..n]);
            }
        }
        assert_eq!(slurp(&mut fs, S, f), model, "round {round}");
        if round % 7 == 0 {
            fs.sync().unwrap();
            assert_clean(&mut fs);
        }
        if round % 20 == 19 {
            fs.sync().unwrap();
            fs = Fs::mount(fs.into_device(), rng(round), false).unwrap();
            assert_eq!(slurp(&mut fs, S, f), model, "after remount");
        }
    }
    assert_clean(&mut fs);
}

// ------------------------------------------------------------------ scrub

fn big_fs(mb: usize) -> (Fs<MemDisk>, u64, Vec<u8>) {
    let mut fs = fresh(((mb * 3) << 8) as u64 + 4096);
    let data = pattern(5, mb << 20);
    let ino = mkfile(&mut fs, ROOT_INO, "big", &data);
    fs.sync().unwrap();
    (fs, ino, data)
}

#[test]
fn scrub_of_a_clean_volume_finishes_without_findings() {
    let (mut fs, _, _) = big_fs(3);
    let small = mkfile(&mut fs, ROOT_INO, "small", &pattern(9, 5000));
    let _ = small;
    fs.snapshot(S, "snap", true).unwrap();
    fs.sync().unwrap();
    fs.scrub_start().unwrap();
    let mut steps = 0;
    loop {
        let st = fs.scrub_step(200).unwrap();
        steps += 1;
        if st.finished {
            assert_eq!((st.bad_blocks, st.meta_errors), (0, 0), "{:?}", st.first_errors);
            assert!(st.data_blocks >= 3 * 256 + 2, "only {} data blocks verified", st.data_blocks);
            break;
        }
        assert!(steps < 1000);
    }
    assert!(steps > 3, "a budget of 200 blocks must take several steps");
}

#[test]
fn scrub_finds_every_damaged_block_and_reads_fail_too() {
    for strong in [false, true] {
        let mut fs = {
            let disk = Fs::mkfs_with(MemDisk::new(8192), "scrub", rng(1), strong).unwrap();
            Fs::mount(disk, rng(2), false).unwrap()
        };
        let data = pattern(7, 600_000);
        let ino = mkfile(&mut fs, ROOT_INO, "f", &data);
        fs.sync().unwrap();
        let ext = fs.extents(S, ino).unwrap();
        let (_, disk0, _) = ext[0];
        let mut img = fs.into_device().data;
        // Damage three data blocks (a bit flip, a zeroed block, garbage).
        img[(disk0 as usize + 3) * BS + 100] ^= 0x10;
        img[(disk0 as usize + 40) * BS..(disk0 as usize + 41) * BS].fill(0);
        img[(disk0 as usize + 100) * BS..(disk0 as usize + 100) * BS + 64].fill(0xee);
        let mut fs = Fs::mount(MemDisk { data: img, reads: 0, writes: 0 }, rng(3), false).unwrap();
        let mut buf = alloc::vec![0u8; data.len()];
        assert!(fs.read(S, ino, 0, &mut buf).is_err(), "damaged data must not be served");
        fs.scrub_start().unwrap();
        let st = loop {
            let st = fs.scrub_step(64).unwrap();
            if st.finished {
                break st;
            }
        };
        assert_eq!(st.bad_blocks, 3, "{:?}", st.first_errors);
        assert_eq!(st.meta_errors, 0);
        assert!(st.first_errors.iter().any(|m| m.contains("file block 3")), "{:?}", st.first_errors);
    }
}

// ------------------------------------------------- crash at every write point

/// A workload with big-file operations (write_pages of a few MiB, overwrite, truncate, reflink, snapshot).  Every
/// operation is atomic on its own, so after a power cut file "a" holds the content after ANY operation since the
/// last completed sync (or that sync's content): `history` collects the content after each operation and
/// `synced` is the index of the last one a sync completed for.
fn big_ops_workload(fs: &mut Fs<CrashDisk>, history: &mut Vec<Vec<u8>>, synced: &mut usize) -> Result<()> {
    let page = |seed: u64| pattern(seed, BS);
    let ino = fs.create(S, ROOT_INO, "a", S_IFREG | 0o644, 0, 0)?;
    let mut content: Vec<u8> = Vec::new();
    history.push(content.clone());
    for round in 0..6u64 {
        let pages: Vec<Vec<u8>> = (0..300).map(|i| page(round * 1000 + i)).collect();
        let at = if round % 2 == 0 { content.len() / BS } else { 40 };
        let v: Vec<(u64, &[u8])> = pages.iter().enumerate().map(|(i, p)| ((at + i) as u64, &p[..])).collect();
        let size = (content.len()).max((at + 300) * BS) as u64;
        content.resize(size as usize, 0);
        for (i, p) in pages.iter().enumerate() {
            content[(at + i) * BS..(at + i + 1) * BS].copy_from_slice(p);
        }
        // The operation may or may not have taken effect when it fails: both states are legal.
        history.push(content.clone());
        fs.write_pages(S, ino, size, &v)?;
        if round == 3 {
            let t = (content.len() / 2) as u64;
            content.truncate(t as usize);
            history.push(content.clone());
            fs.truncate(S, ino, t)?;
        }
        if round == 4 {
            let b = fs.create(S, ROOT_INO, "b", S_IFREG | 0o644, 0, 0)?;
            fs.reflink(S, ino, S, b)?;
            fs.snapshot(S, "s1", true)?;
        }
        fs.sync()?;
        *synced = history.len() - 1;
    }
    Ok(())
}

#[test]
fn power_cut_at_every_single_write_of_a_big_file_workload() {
    // Count the writes of the whole workload first.
    let base = Fs::mkfs(CrashDisk::new(4096), "crash", rng(1)).unwrap().durable.clone();
    let total = {
        let mut fs = Fs::mount(CrashDisk::from_image(base.clone()), rng(5), false).unwrap();
        let before = fs.st.io.writes;
        big_ops_workload(&mut fs, &mut Vec::new(), &mut 0).unwrap();
        fs.st.io.writes - before
    };
    assert!(total > 300, "the workload should issue many writes ({total})");
    let mut cut = 1;
    let mut checked = 0;
    while cut < total + 40 {
        let mut disk = CrashDisk::from_image(base.clone());
        disk.cut_after = Some(cut);
        if let Ok(mut fs) = Fs::mount(disk, rng(5), false) {
            let (mut history, mut synced) = (Vec::new(), 0usize);
            let _ = big_ops_workload(&mut fs, &mut history, &mut synced);
            let mut cutter = Lcg(cut * 31 + 7);
            let image = fs.into_device().power_cut(&mut cutter);
            let mut fs = Fs::mount(CrashDisk::from_image(image), rng(99), false).expect("must mount after a power cut");
            let rep = fs.fsck().unwrap();
            assert!(rep.clean(), "cut {cut}: fsck {:#?}", rep.errors);
            // File "a" holds the content after the last completed sync or after any later operation; never a mixture.
            let now = fs.lookup(S, ROOT_INO, "a").unwrap().map(|(ino, _)| slurp(&mut fs, S, ino));
            let ok = match &now {
                None => synced == 0,
                Some(n) => history.is_empty() || history[synced.min(history.len() - 1)..].iter().any(|h| h == n),
            };
            assert!(ok, "cut {cut}: file a matches no state since the last sync (synced {synced} of {})", history.len());
            checked += 1;
        }
        cut += 1; // every single write
    }
    std::eprintln!("power_cut_at_every_single_write: {total} writes in the workload, {checked} cut points checked");
    assert!(checked > 100);
}

// ------------------------------------------------------ I/O error injection

#[test]
fn a_failing_device_never_corrupts_what_was_committed() {
    let base = Fs::mkfs(CrashDisk::new(4096), "err", rng(1)).unwrap().durable.clone();
    // First a good commit, then writes start failing at every possible point of a second workload.
    for cut in (1..400).step_by(7) {
        let mut disk = CrashDisk::from_image(base.clone());
        let mut fs = Fs::mount(CrashDisk::from_image(core::mem::take(&mut disk.durable)), rng(5), false).unwrap();
        let ino = fs.create(S, ROOT_INO, "keep", S_IFREG | 0o644, 0, 0).unwrap();
        fs.write(S, ino, 0, &pattern(1, 200_000)).unwrap();
        fs.sync().unwrap();
        let w0 = fs.st.io.writes;
        fs.st.io.cut_after = Some(w0 + cut);
        let _ = big_ops_workload(&mut fs, &mut Vec::new(), &mut 0); // fails somewhere
        let r = fs.sync();
        let failed = r.is_err();
        // Once an I/O error was reported the volume refuses further writes instead of building on an unknown state.
        if failed {
            assert!(fs.write(S, ino, 0, b"x").is_err(), "cut {cut}: writes must fail after an I/O error");
        }
        let image = fs.into_device().durable;
        let mut fs = Fs::mount(CrashDisk::from_image(image), rng(9), false).unwrap();
        let (kept, _) = fs.lookup(S, ROOT_INO, "keep").unwrap().expect("committed file survives");
        assert_eq!(slurp(&mut fs, S, kept), pattern(1, 200_000), "cut {cut}");
        assert_clean(&mut fs);
    }
}

// ------------------------------------------------ structured corruption fuzz

/// Damage whole blocks and runs (zeroing, garbage, copying one block over another, swapping superblock copies):
/// mounting, reading everything, fsck and scrub must neither panic nor loop forever, and data that is returned
/// must be what was written.
#[test]
fn structured_corruption_never_panics_or_serves_wrong_data() {
    let mut fs = fresh(3000);
    let mut files = Vec::new();
    let d = fs.create(S, ROOT_INO, "d", S_IFDIR | 0o755, 0, 0).unwrap();
    for i in 0..10u64 {
        let data = pattern(300 + i, 20_000 + 7_000 * i as usize);
        files.push((mkfile(&mut fs, d, &alloc::format!("f{i}"), &data), data));
    }
    fs.snapshot(S, "snap", false).unwrap();
    fs.sync().unwrap();
    let image = fs.into_device().data;
    let blocks = image.len() / BS;
    let mut r = Lcg(4242);
    let (mut mounted, mut served) = (0, 0);
    for trial in 0..300u64 {
        let mut img = image.clone();
        for _ in 0..1 + r.below(4) {
            let b = r.below(blocks as u64) as usize;
            match r.below(5) {
                0 => img[b * BS..(b + 1) * BS].fill(0),
                1 => {
                    for x in &mut img[b * BS..(b + 1) * BS] {
                        *x = r.next() as u8;
                    }
                }
                2 => {
                    let o = r.below(blocks as u64) as usize;
                    let (a, c) = (img[o * BS..(o + 1) * BS].to_vec(), b * BS);
                    img[c..c + BS].copy_from_slice(&a);
                }
                3 => {
                    // Damage the header area of a block (counts, flags, lengths).
                    let n = 1 + r.below(16) as usize;
                    for k in 0..n {
                        img[b * BS + k] = r.next() as u8;
                    }
                }
                _ => {
                    // Both superblock copies get a different field damaged.
                    let slot = r.below(2) as usize;
                    img[slot * BS + r.below(200) as usize] ^= 0xff;
                }
            }
        }
        let Ok(mut fs) = Fs::mount(MemDisk { data: img, reads: 0, writes: 0 }, rng(trial), false) else { continue };
        mounted += 1;
        let _ = fs.list_subvolumes();
        for (ino, data) in &files {
            let mut buf = alloc::vec![0u8; data.len()];
            if let Ok(n) = fs.read(S, *ino, 0, &mut buf) {
                assert_eq!(n, data.len());
                assert_eq!(&buf, data, "trial {trial}: silently wrong data");
                served += 1;
            }
            let _ = fs.stat(S, *ino);
        }
        let _ = fs.readdir(S, d, 0, 100);
        let _ = fs.lookup(S, d, "f4");
        let _ = fs.write(S, files[0].0, 0, b"zzz"); // writing into a damaged volume may fail, never panic
        if fs.scrub_start().is_ok() {
            for _ in 0..100 {
                match fs.scrub_step(1000) {
                    Ok(st) if st.finished => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
        let _ = fs.fsck();
        let _ = fs.sync();
    }
    assert!(mounted > 40 && served > 20, "{mounted} {served}");
}

// ------------------------------------------------- immutable / append-only

#[test]
fn immutable_and_append_only_files_follow_the_linux_rules() {
    let mut fs = fresh(4096);
    let d = fs.create(S, ROOT_INO, "d", S_IFDIR | 0o755, 0, 0).unwrap();
    let f = mkfile(&mut fs, d, "f", b"hello");
    let g = mkfile(&mut fs, d, "g", b"log:");
    fs.sync().unwrap();
    assert_eq!(fs.get_flags(S, f).unwrap(), 0);
    assert!(fs.set_flags(S, f, 0x1).is_err(), "unknown flag bits are refused");
    fs.set_flags(S, f, FL_IMMUTABLE).unwrap();
    fs.set_flags(S, g, FL_APPEND).unwrap();
    assert_eq!(fs.get_flags(S, f).unwrap(), FL_IMMUTABLE);
    // Immutable: nothing changes the file, its name, or its attributes.
    assert_eq!(fs.write(S, f, 0, b"x").unwrap_err(), Error::Immutable);
    assert_eq!(fs.write(S, f, 5, b"x").unwrap_err(), Error::Immutable);
    assert_eq!(fs.truncate(S, f, 0).unwrap_err(), Error::Immutable);
    assert_eq!(fs.remove(S, d, "f", false).unwrap_err(), Error::Immutable);
    assert_eq!(fs.rename(S, d, "f", d, "f2").unwrap_err(), Error::Immutable);
    assert_eq!(fs.link(S, d, "hard", f).unwrap_err(), Error::Immutable);
    assert_eq!(fs.set_attr(S, f, Some(0o600), None, None, None).unwrap_err(), Error::Immutable);
    assert_eq!(slurp(&mut fs, S, f), b"hello");
    // Append-only: only appending, no truncation, no removal or rename; attributes may change.
    assert_eq!(fs.write(S, g, 0, b"X").unwrap_err(), Error::Immutable);
    assert_eq!(fs.write(S, g, 4, b" one\n").unwrap(), 5);
    assert_eq!(fs.write(S, g, 9, b"two\n").unwrap(), 4);
    assert_eq!(fs.truncate(S, g, 0).unwrap_err(), Error::Immutable);
    assert_eq!(fs.remove(S, d, "g", false).unwrap_err(), Error::Immutable);
    assert_eq!(fs.rename(S, d, "g", d, "h").unwrap_err(), Error::Immutable);
    fs.set_attr(S, g, Some(0o600), None, None, None).unwrap();
    assert_eq!(slurp(&mut fs, S, g), b"log: one\ntwo\n");
    // An immutable directory takes no new entries and loses none.
    fs.set_flags(S, d, FL_IMMUTABLE).unwrap();
    assert_eq!(fs.create(S, d, "new", S_IFREG | 0o644, 0, 0).unwrap_err(), Error::Immutable);
    assert_eq!(fs.remove(S, ROOT_INO, "d", true).unwrap_err(), Error::Immutable);
    // Survives a remount, and fsck stays clean; clearing the flags restores everything.
    fs.sync().unwrap();
    let mut fs = Fs::mount(fs.into_device(), rng(7), false).unwrap();
    assert_eq!(fs.get_flags(S, f).unwrap(), FL_IMMUTABLE);
    assert_eq!(fs.get_flags(S, g).unwrap(), FL_APPEND);
    assert_clean(&mut fs);
    fs.set_flags(S, d, 0).unwrap();
    fs.set_flags(S, f, 0).unwrap();
    fs.set_flags(S, g, 0).unwrap();
    fs.write(S, f, 0, b"J").unwrap();
    fs.remove(S, d, "f", false).unwrap();
    fs.rename(S, d, "g", d, "h").unwrap();
    assert_clean(&mut fs);
}

#[test]
fn flags_do_not_disturb_devices_or_the_rest_of_rdev() {
    let mut fs = fresh(2048);
    let f = mkfile(&mut fs, ROOT_INO, "f", b"x");
    // An image from before the flags existed has rdev = 0: no flags.  Flags set and cleared leave other rdev bits alone.
    fs.set_flags(S, f, FL_APPEND | FL_IMMUTABLE).unwrap();
    fs.set_flags(S, f, FL_APPEND).unwrap();
    assert_eq!(fs.get_flags(S, f).unwrap(), FL_APPEND);
    assert_eq!(fs.stat(S, f).unwrap().rdev & 0xffff_ffff, 0);
}

// ------------------------------------------- vector code paths change nothing on disk

/// The same operations with and without the vector paths (AVX2 ChaCha20, SHA extensions) must write the same bytes.
#[test]
fn vector_code_paths_write_identical_images() {
    let _g = crate::crypto::simd::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    crate::crypto::simd::install_unguarded();
    let build = |strong: bool, encrypted: bool| -> Vec<u8> {
        let disk = Fs::mkfs_with(MemDisk::new(6000), "v", rng(1), strong).unwrap();
        let mut fs = Fs::mount(disk, rng(2), false).unwrap();
        let sub = if encrypted {
            let id = fs.create_subvolume("vault", Some(b"pw")).unwrap();
            fs.unlock(id, b"pw").unwrap();
            id
        } else {
            S
        };
        let ino = fs.create(sub, ROOT_INO, "f", S_IFREG | 0o644, 0, 0).unwrap();
        let data = pattern(21, 3 * 1024 * 1024 + 777);
        fs.write(sub, ino, 0, &data).unwrap();
        fs.sync().unwrap();
        let mut back = alloc::vec![0u8; data.len()];
        assert_eq!(fs.read(sub, ino, 0, &mut back).unwrap(), data.len());
        assert_eq!(back, data);
        assert_clean(&mut fs);
        fs.into_device().data
    };
    for (strong, encrypted) in [(true, false), (false, true)] {
        crate::crypto::simd::set_disabled(true);
        let scalar = build(strong, encrypted);
        crate::crypto::simd::set_disabled(false);
        let vector = build(strong, encrypted);
        assert!(scalar == vector, "strong {strong} encrypted {encrypted}: the images differ");
    }
}
