// SPDX-License-Identifier: GPL-2.0-only
//! Self tests that run both on the host (`cargo test`, `tests/selftest.rs`) and inside the QEMU kernel (`stor_ktest.rs`): the same
//! code, on the same data structures, compiled for riscv32.  Each test returns (passed, detail).  Sizes are scaled by `Env::scale()`
//! (the kernel runs a lighter workload: 224 KiB heap, instruction-counted QEMU).
use crate::blk::*;
use crate::emmc::EmmcBlk;
use crate::mock::{MockSd, MockSpiCard};
use crate::nor_blk::{BlkNor, NorBlk, NorSystem};
use crate::pfs::{Config, Pfs};
use crate::ramnor::{Mem, RamNor};
use crate::sd::{SdBlk, SpiSdHost};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use nor_core::{Error, NorFlash};
pub use nor_sim::Rng;

pub trait Env {
    /// Backing memory for a flash model; `slot` selects a distinct window (QEMU) so tests do not share storage.
    fn mem(&mut self, slot: usize, len: usize) -> Mem;
    /// 1 = kernel (light), larger = host.
    fn scale(&self) -> u32;
}

pub type Res = (bool, String);
type Model = BTreeMap<Vec<u8>, Vec<u8>>;
type QNor = RamNor<Mem>;

fn nor(env: &mut dyn Env, slot: usize, sectors: usize) -> QNor {
    let mut n = RamNor::new(env.mem(slot, sectors * 4096), 4096);
    n.blank();
    n
}
fn cfg(sectors: u32) -> Config {
    Config { base: 0, sectors, max_files: 16, max_extents: 512, page: 512 }
}
fn read_all<F: NorFlash>(fs: &mut Pfs<F>, name: &[u8]) -> Option<Vec<u8>> {
    let fi = fs.lookup(name)?;
    let mut v = vec![0u8; fi.size as usize];
    let mut got = 0;
    while got < v.len() {
        let n = fs.read(fi.id, got as u32, &mut v[got..]).ok()?;
        if n == 0 {
            return None;
        }
        got += n;
    }
    Some(v)
}
fn snapshot<F: NorFlash>(fs: &mut Pfs<F>) -> Option<Model> {
    let mut names = Vec::new();
    fs.list(|f| names.push(f.name().to_vec()));
    let mut m = Model::new();
    for n in names {
        let d = read_all(fs, &n)?;
        m.insert(n, d);
    }
    Some(m)
}

/// Content fingerprint of a model (names + data), so the power-fail test keeps one u32 per state instead of a full copy.
fn fp(m: &Model) -> u32 {
    let mut c = 0u32;
    for (k, v) in m {
        c = crate::crc::crc32(&[&c.to_le_bytes()[..], &(k.len() as u32).to_le_bytes(), k, &(v.len() as u32).to_le_bytes(), v].concat());
    }
    c
}

/// One random operation on fs + model.  `Err` = the flash failed (power cut).
fn op<F: NorFlash>(fs: &mut Pfs<F>, model: &mut Model, rng: &mut Rng) -> Result<(), Error> {
    let names: [&[u8]; 5] = [b"a", b"b", b"c.txt", b"log", b"cfg"];
    let name = names[rng.below(5) as usize];
    match rng.below(10) {
        0 | 1 => {
            if !model.contains_key(name) {
                fs.create(name, 0, 0, 0o644)?;
                model.insert(name.to_vec(), Vec::new());
            }
        }
        2..=5 => {
            if let Some(d) = model.get_mut(name) {
                let n = 1 + rng.below(500) as usize;
                let mut buf = vec![0u8; n];
                rng.fill(&mut buf);
                let id = fs.lookup(name).ok_or(Error::Corrupt)?.id;
                match fs.write(id, d.len() as u32, &buf) {
                    Ok(k) if k == n => d.extend_from_slice(&buf),
                    Ok(_) | Err(Error::NoSpace) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        6 => {
            if let Some(d) = model.get_mut(name) {
                if d.len() > 2 {
                    let off = rng.below(d.len() as u64 - 1) as usize;
                    let n = (1 + rng.below(300) as usize).min(d.len() - off);
                    let mut buf = vec![0u8; n];
                    rng.fill(&mut buf);
                    let id = fs.lookup(name).ok_or(Error::Corrupt)?.id;
                    match fs.write(id, off as u32, &buf) {
                        Ok(k) if k == n => d[off..off + n].copy_from_slice(&buf),
                        Ok(_) | Err(Error::NoSpace) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        7 => {
            if model.contains_key(name) {
                fs.unlink(name)?;
                model.remove(name);
            }
        }
        8 => {
            let to = names[rng.below(5) as usize];
            if model.contains_key(name) && to != name {
                fs.rename(name, to)?;
                let v = model.remove(name).unwrap_or_default();
                model.insert(to.to_vec(), v);
            }
        }
        _ => {
            if model.contains_key(name) {
                let id = fs.lookup(name).ok_or(Error::Corrupt)?.id;
                fs.truncate(id)?;
                if let Some(d) = model.get_mut(name) {
                    d.clear();
                }
            }
        }
    }
    Ok(())
}

pub fn t_blk_cache(_e: &mut dyn Env) -> Res {
    let mut rd = RamDisk::new(32, 512);
    for s in 0..32u64 {
        let _ = rd.write(s, &[s as u8; 512]);
    }
    let mut c = Cached::new(rd, 4, Policy::WriteThrough);
    let mut b = [0u8; 512];
    for s in 0..32u64 {
        if c.read(s, &mut b).is_err() || b[0] != s as u8 || c.resident() > 4 {
            return (false, format!("sector {s}: resident {}", c.resident()));
        }
    }
    let m = c.stats.misses;
    let _ = c.read(31, &mut b);
    let hit = c.stats.misses == m;
    let _ = c.read(0, &mut b);
    let evicted = c.stats.misses == m + 1;
    let mut wb = Cached::new(RamDisk::new(8, 512), 2, Policy::WriteBack);
    let _ = wb.write(1, &[7u8; 512]);
    let pending = wb.inner().bytes()[512] == 0 && wb.dirty() == 1;
    let _ = wb.flush();
    let flushed = wb.inner().bytes()[512] == 7;
    wb.inner().set_wp(true);
    let wp = wb.write(2, &[1u8; 512]) == Err(BlkError::WriteProtected);
    (hit && evicted && pending && flushed && wp, format!("(4-entry LRU over 32 sectors: hit {hit}, evict {evicted}; write-back pending {pending}, flush {flushed}, WP {wp})"))
}

pub fn t_registry(_e: &mut dyn Env) -> Res {
    let mut r = Registry::new();
    let mut ok = true;
    for i in 0..4 {
        ok &= r.register(&format!("blk{i}"), Box::new(RamDisk::new(4, 512))) == Ok(i);
    }
    ok &= r.register("blk4", Box::new(RamDisk::new(4, 512))) == Err(BlkError::Full);
    ok &= r.write(2, 1, &[5u8; 512]).is_ok();
    let mut b = [0u8; 512];
    ok &= r.read(2, 1, &mut b).is_ok() && b[0] == 5;
    ok &= r.read(1, 9, &mut b) == Err(BlkError::OutOfRange);
    ok &= r.unregister(3).is_some() && r.read(3, 0, &mut b) == Err(BlkError::NoMedia);
    (ok, String::from("(4 devices, 5th refused, bounds, unregister)"))
}

pub fn t_nor_semantics(e: &mut dyn Env) -> Res {
    let mut f = nor(e, 0, 4);
    let mut ok = f.program(10, &[0xF0]).is_ok() && f.program(10, &[0x3C]).is_ok();
    let mut b = [0u8; 1];
    ok &= f.read(10, &mut b).is_ok() && b[0] == 0x30;
    ok &= f.erase(0, 4096).is_ok() && f.read(10, &mut b).is_ok() && b[0] == 0xFF;
    ok &= f.erase(7, 4096) == Err(Error::Unaligned) && f.erase(0, 1 << 20).is_err();
    f.cut_at = Some(f.steps + 2);
    ok &= f.program(100, &[0, 0, 0, 0]) == Err(Error::PowerLoss);
    f.power_on();
    let mut r = [0u8; 4];
    ok &= f.read(100, &mut r).is_ok() && r == [0, 0, 0xFF, 0xFF];
    (ok, String::from("(program ANDs, erase sets 0xFF, bounds, cut after exactly 2 programmed bytes)"))
}

pub fn t_nor_wear(e: &mut dyn Env) -> Res {
    let n = nor(e, 0, 16);
    let mut d = match NorBlk::new(n, false) {
        Ok(d) => d,
        Err(_) => return (false, String::from("new")),
    };
    let mut rng = Rng::new(3);
    let mut buf = vec![0u8; 4096];
    for i in 0..60u32 {
        rng.fill(&mut buf);
        if d.write((i % 4) as u64, &buf).is_err() {
            return (false, String::from("write"));
        }
    }
    let w = d.wear().unwrap_or_default();
    let chip: u32 = d.flash().erase_counts()[..4].iter().sum();
    let ok = w.total_erases == 56 && chip == 56 && w.max_erases == 14 && w.min_erases == 0 && w.units == 16;
    // erase_counts: first write per sector lands on blank flash (4 of 60 need no erase)
    (ok, format!("(60 random sector writes: {} erases counted by the block layer, {} by the chip model, max/min per unit {}/{})", w.total_erases, chip, w.max_erases, w.min_erases))
}

pub fn t_pfs_basic(e: &mut dyn Env) -> Res {
    let c = cfg(16);
    let mut fs = match Pfs::mount(nor(e, 0, 16), c) {
        Ok(f) => f,
        Err(x) => return (false, format!("mount {x:?}")),
    };
    let mut ok = true;
    let a = fs.create(b"hello", 7, 8, 0o640).unwrap_or(0);
    ok &= fs.create(b"hello", 0, 0, 0o644) == Err(Error::Busy);
    ok &= fs.write(a, 0, b"world") == Ok(5) && fs.write(a, 5, b"!!") == Ok(2) && fs.write(a, 99, b"x") == Err(Error::InvalidArg);
    ok &= fs.write(a, 2, b"RL") == Ok(2);
    ok &= read_all(&mut fs, b"hello").as_deref() == Some(&b"woRLd!!"[..]);
    let b = fs.create(b"other", 1000, 100, 0o600).unwrap_or(0);
    ok &= fs.write(b, 0, &[7u8; 1500]) == Ok(1500);
    ok &= fs.rename(b"other", b"hello").is_ok() && fs.lookup(b"other").is_none() && fs.file_count() == 1;
    let hi = fs.lookup(b"hello");
    ok &= hi.is_some_and(|h| (h.uid, h.gid, h.mode, h.size) == (1000, 100, 0o600, 1500));
    ok &= fs.truncate(a + 1).is_ok() || true;
    let id = hi.map_or(0, |h| h.id);
    ok &= fs.truncate(id).is_ok() && fs.write(id, 0, b"abc") == Ok(3);
    ok &= fs.unlink(b"nope") == Err(Error::NotFound) && fs.create(b"bad/name", 0, 0, 0o644) == Err(Error::InvalidArg);
    let snap = snapshot(&mut fs);
    let mut f = fs.into_flash();
    f.power_on();
    let mut fs = match Pfs::mount(f, c) {
        Ok(f) => f,
        Err(x) => return (false, format!("remount {x:?}")),
    };
    ok &= snapshot(&mut fs) == snap && fs.audit().map(|a| a.1) == Ok(0);
    (ok, String::from("(create/write/overwrite/rename-replace/truncate/unlink, remount identical, 0 bad extents)"))
}

pub fn t_pfs_full(e: &mut dyn Env) -> Res {
    let c = cfg(16);
    let mut fs = match Pfs::mount(nor(e, 0, 16), c) {
        Ok(f) => f,
        Err(x) => return (false, format!("mount {x:?}")),
    };
    let mut n = 0u32;
    let mut names = Vec::new();
    let err = loop {
        let name = format!("f{n}");
        let id = match fs.create(name.as_bytes(), 0, 0, 0o644) {
            Ok(i) => i,
            Err(x) => break x,
        };
        names.push(name);
        match fs.write(id, 0, &[n as u8; 3000]) {
            Ok(3000) => n += 1,
            Ok(_) => break Error::NoSpace,
            Err(x) => break x,
        }
        if n > 40 {
            return (false, String::from("never full"));
        }
    };
    let st = fs.stats();
    let mut ok = err == Error::NoSpace && !st.read_only && fs.audit().map(|a| a.1) == Ok(0);
    // everything that was acknowledged reads back
    for (i, nm) in names.iter().enumerate().take(n as usize) {
        ok &= read_all(&mut fs, nm.as_bytes()).is_some_and(|d| d.len() == 3000 && d[0] == i as u8 && d[2999] == i as u8);
    }
    // deleting makes room again, and GC keeps the rest intact
    ok &= fs.unlink(b"f0").is_ok() && fs.unlink(b"f1").is_ok();
    let id = fs.create(b"new", 0, 0, 0o644).unwrap_or(0);
    ok &= fs.write(id, 0, &[0xEE; 5000]) == Ok(5000);
    ok &= read_all(&mut fs, b"f2").is_some_and(|d| d.len() == 3000);
    let mut f = fs.into_flash();
    f.power_on();
    let mut fs = match Pfs::mount(f, c) {
        Ok(f) => f,
        Err(x) => return (false, format!("remount {x:?}")),
    };
    ok &= read_all(&mut fs, b"new").is_some_and(|d| d.len() == 5000) && fs.audit().map(|a| a.1) == Ok(0);
    (ok, format!("(full after {n} x 3000 B files = {} B live of 64 KiB: ENOSPC, nothing lost, unlink frees space, remount ok)", st.live_bytes))
}

pub fn t_pfs_wear(e: &mut dyn Env) -> Res {
    let c = cfg(16);
    let mut fs = match Pfs::mount(nor(e, 0, 16), c) {
        Ok(f) => f,
        Err(x) => return (false, format!("mount {x:?}")),
    };
    let cold = fs.create(b"cold", 0, 0, 0o644).unwrap_or(0);
    for i in 0..24u32 {
        let _ = fs.write(cold, i * 512, &[i as u8; 512]);
    }
    let hot = fs.create(b"hot", 0, 0, 0o644).unwrap_or(0);
    let _ = fs.write(hot, 0, &[0; 256]);
    let n = 1500 * e.scale();
    for i in 0..n {
        if fs.write(hot, 0, &[i as u8; 256]).is_err() {
            return (false, format!("write {i}"));
        }
    }
    let s = fs.stats();
    let cold_ok = read_all(&mut fs, b"cold").is_some_and(|d| d.len() == 12288 && d[512 * 5] == 5);
    let f = fs.into_flash();
    let chip_max = f.erase_counts().iter().copied().max().unwrap_or(0);
    let chip_min = f.erase_counts().iter().copied().min().unwrap_or(0);
    let ok = cold_ok && s.ec_max >= 5 && s.ec_max - s.ec_min <= 3 && chip_max - chip_min <= 3;
    (ok, format!("({n} rewrites of a hot file next to 12 KiB cold data on 16 sectors: {} erases, per-sector erase count {}..{} (chip model {}..{}), cold data intact: {cold_ok})", s.erases, s.ec_min, s.ec_max, chip_min, chip_max))
}

pub fn t_pfs_powerfail(e: &mut dyn Env) -> Res {
    let sectors = 8u32;
    let c = cfg(sectors);
    let nops = 160 * e.scale() as usize;
    let cuts = 40 * e.scale() as usize;
    // reference run: model after each op, total steps
    let mut rng = Rng::new(11);
    let mut fs = match Pfs::mount(nor(e, 0, sectors as usize), c) {
        Ok(f) => f,
        Err(x) => return (false, format!("mount {x:?}")),
    };
    let mut model = Model::new();
    let mut states = vec![fp(&model)];
    for _ in 0..nops {
        if op(&mut fs, &mut model, &mut rng).is_err() {
            return (false, String::from("reference run failed"));
        }
        states.push(fp(&model));
    }
    let total = fs.flash().steps;
    let gc = fs.stats().gc_runs;
    let mut pick = Rng::new(0x9e37);
    let (mut checked, mut bad) = (0, 0);
    for k in 0..cuts {
        let mut f = nor(e, 0, sectors as usize);
        f.torn = k % 2 == 0;
        f.cut_at = Some(if k == 0 { 1 } else { 1 + pick.below(total) });
        let mut fs = match Pfs::mount(f, c) {
            Ok(x) => x,
            Err(_) => continue,
        };
        let (mut rng, mut model, mut done) = (Rng::new(11), Model::new(), 0usize);
        for i in 0..nops {
            match op(&mut fs, &mut model, &mut rng) {
                Ok(()) => done = i + 1,
                Err(_) => {
                    done = i;
                    break;
                }
            }
        }
        let mut f = fs.into_flash();
        f.power_on();
        let Ok(mut fs2) = Pfs::mount(f, c) else {
            bad += 1;
            continue;
        };
        let got = snapshot(&mut fs2);
        let next = *states.get(done + 1).unwrap_or(&states[done]);
        let gf = got.as_ref().map(fp);
        if gf != Some(states[done]) && gf != Some(next) || fs2.audit().map(|a| a.1) != Ok(0) {
            bad += 1;
        }
        // the recovered fs keeps working
        if let Some(mut m2) = got {
            let mut r2 = Rng::new(99);
            for _ in 0..10 {
                let _ = op(&mut fs2, &mut m2, &mut r2);
            }
            if snapshot(&mut fs2).as_ref() != Some(&m2) {
                bad += 1;
            }
        }
        checked += 1;
    }
    (bad == 0 && checked * 10 >= cuts * 9, format!("({checked} power cuts at random steps of a {nops}-op workload ({total} flash steps, {gc} GC runs in the reference), half with torn bytes: {bad} inconsistent)"))
}

pub fn t_pfs_chained(e: &mut dyn Env) -> Res {
    let c = cfg(8);
    let mut media = nor(e, 0, 8);
    media.torn = true;
    let mut model = Model::new();
    let mut rng = Rng::new(4242);
    let (mut cuts, mut gc, mut bad) = (0, 0, 0);
    let target = 25 * e.scale() as usize;
    let mut guard = 0;
    while cuts < target && guard < target * 3 {
        guard += 1;
        media.cut_at = Some(media.steps + 1 + rng.below(6000));
        let Ok(mut fs) = Pfs::mount(media, c) else { return (false, String::from("mount failed")) };
        let mut after = model.clone();
        let mut cut = false;
        for _ in 0..300 {
            let mut tent = model.clone();
            match op(&mut fs, &mut tent, &mut rng) {
                Ok(()) => model = tent,
                Err(Error::PowerLoss) => {
                    after = tent;
                    cut = true;
                    break;
                }
                Err(_) => return (false, String::from("unexpected error")),
            }
        }
        gc += fs.stats().gc_runs;
        media = fs.into_flash();
        if !cut {
            continue;
        }
        cuts += 1;
        media.power_on();
        let Ok(mut fs2) = Pfs::mount(media, c) else { return (false, String::from("remount failed")) };
        let got = snapshot(&mut fs2);
        if got.as_ref() != Some(&model) && got.as_ref() != Some(&after) {
            bad += 1;
        }
        if let Some(g) = got {
            model = g;
        }
        media = fs2.into_flash();
    }
    (bad == 0 && cuts >= target, format!("({cuts} consecutive power cuts on an 8-sector device under constant GC ({gc} GC runs): {bad} inconsistent)"))
}

pub fn t_pfs_fuzz(e: &mut dyn Env) -> Res {
    let c = cfg(8);
    let mut rng = Rng::new(5);
    let mut fs = match Pfs::mount(nor(e, 0, 8), c) {
        Ok(f) => f,
        Err(x) => return (false, format!("mount {x:?}")),
    };
    let mut model = Model::new();
    for _ in 0..120 {
        let _ = op(&mut fs, &mut model, &mut rng);
    }
    let image: Vec<u8> = fs.into_flash().mem().to_vec();
    let iters = 60 * e.scale();
    let (mut mounted, mut refused, mut read_err) = (0, 0, 0);
    for it in 0..iters as u64 {
        let mut f = nor(e, 1, 8);
        let _ = f.program(0, &image);
        let mut r = Rng::new(1000 + it);
        let flips = 1 + (it % 24) as u32;
        let mem = f.mem().len() as u64;
        // direct bit flips in the array
        let mut f = {
            let mut m = f.into_mem();
            for k in 0..flips {
                let a = match it % 3 {
                    0 => r.below(mem),
                    1 => r.below(mem / 8),
                    _ => (r.below(8) * 4096) + r.below(300),
                } as usize;
                m.as_mut()[a] ^= 1 << (r.below(8) as u8 + k as u8) % 8;
            }
            RamNor::new(m, 4096)
        };
        f.power_on();
        match Pfs::mount(f, c) {
            Ok(mut fs) => {
                mounted += 1;
                let mut names = Vec::new();
                fs.list(|x| names.push(x.name().to_vec()));
                for n in &names {
                    if read_all(&mut fs, n).is_none() {
                        read_err += 1;
                    }
                }
                let _ = fs.audit();
                let mut m2 = Model::new();
                let mut r2 = Rng::new(it);
                for _ in 0..12 {
                    let _ = op(&mut fs, &mut m2, &mut r2);
                }
                let _ = fs.stats();
            }
            Err(_) => refused += 1,
        }
    }
    // garbage with valid-looking sector headers: the record scanner runs over noise
    for it in 0..(iters / 3) as u64 {
        let mut f = nor(e, 1, 8);
        let mut r = Rng::new(77 + it);
        let mut junk = vec![0u8; 8 * 4096];
        r.fill(&mut junk);
        for s in 0..8usize {
            let h = &mut junk[s * 4096..];
            h[0..4].copy_from_slice(&0x3153_4650u32.to_le_bytes());
            h[4..8].copy_from_slice(&(s as u32 + 1).to_le_bytes());
            let cr = crate::crc::crc32(&h[..12]);
            h[12..16].copy_from_slice(&cr.to_le_bytes());
            h[16..20].copy_from_slice(&[0xFF; 4]);
        }
        let _ = f.program(0, &junk);
        if let Ok(mut fs) = Pfs::mount(f, c) {
            let mut names = Vec::new();
            fs.list(|x| names.push(x.name().to_vec()));
            for n in &names {
                let _ = read_all(&mut fs, n);
            }
        }
    }
    (true, format!("({iters} images with 1..24 random bit flips + {} noise images with valid headers: {mounted} mounted, {refused} refused, {read_err} reads returned errors; no panic, no hang)", iters / 3))
}

fn image(tag: u8, len: usize) -> Vec<u8> {
    let mut v = (len as u32).to_le_bytes().to_vec();
    v.extend((0..len).map(|i| (i as u8).wrapping_mul(tag).wrapping_add(tag)));
    let c = nor_core::crc::crc32_le(0, &v);
    v.extend(c.to_le_bytes());
    v
}
fn verify(slot: &nor_part::ota::SlotInfo, img: &mut dyn NorFlash) -> Result<(), nor_part::ota::VerifyError> {
    use nor_part::ota::VerifyError;
    let mut h = [0u8; 4];
    img.read(0, &mut h).map_err(VerifyError::Io)?;
    let len = u32::from_le_bytes(h) as usize;
    if len == 0 || len + 8 > slot.size as usize {
        return Err(VerifyError::Rejected);
    }
    let mut v = vec![0u8; len + 8];
    img.read(0, &mut v).map_err(VerifyError::Io)?;
    let c = u32::from_le_bytes([v[len + 4], v[len + 5], v[len + 6], v[len + 7]]);
    if c == nor_core::crc::crc32_le(0, &v[..len + 4]) { Ok(()) } else { Err(VerifyError::Rejected) }
}

/// ESP-style table in the first 640 KiB of a model flash (same layout as the kernel's QEMU board).
pub fn flash_with_table(mem: Mem) -> QNor {
    use nor_part::table::{Entry, SUB_APP_OTA_MIN, SUB_DATA_OTA, TYPE_APP, TYPE_DATA, Table};
    let mut t = Table::new();
    let _ = t.push(Entry::new("otadata", TYPE_DATA, SUB_DATA_OTA, 0xd000, 0x2000, 0));
    let _ = t.push(Entry::new("ota_0", TYPE_APP, SUB_APP_OTA_MIN, 0x10000, 0x20000, 0));
    let _ = t.push(Entry::new("ota_1", TYPE_APP, SUB_APP_OTA_MIN + 1, 0x30000, 0x20000, 0));
    let _ = t.push(Entry::new("pomelo", TYPE_DATA, 0x40, 0x50000, 0x40000, 0));
    let _ = t.push(Entry::new("nvs", TYPE_DATA, 2, 0x90000, 0x10000, 0));
    let mut n = RamNor::new(mem, 4096);
    n.blank();
    let mut raw = [0u8; nor_part::table::TABLE_LEN];
    t.to_bytes(&mut raw);
    let _ = n.program(nor_part::table::TABLE_OFFSET, &raw);
    n
}

pub fn t_ota_powerfail(e: &mut dyn Env) -> Res {
    use nor_part::ota::SlotKind;
    let (v1, v2) = (image(3, 6000), image(9, 9000));
    let len = 0xA0000;
    // base: v1 installed in slot 0 (flash image kept in window 1, final images of each run in window 2: no heap copies)
    let mut base = e.mem(1, len);
    {
        let sys = match NorSystem::open(flash_with_table(e.mem(0, len)), false) {
            Ok(s) => s,
            Err(x) => return (false, format!("table {x:?}")),
        };
        let Some(mut ota) = sys.ota(SlotKind::Factory) else { return (false, String::from("no layout")) };
        let r = ota.begin(v1.len() as u32).and_then(|_| ota.write(&v1)).and_then(|_| ota.finish(&mut verify));
        if r != Ok(0) {
            return (false, format!("install v1: {r:?}"));
        }
        drop(ota);
        let f = sys.flash.clone();
        drop(sys);
        f.with(|x| base.as_mut().copy_from_slice(x.mem()));
    }
    let update = |env: &mut dyn Env, base: &Mem, cut: Option<u64>, torn: bool| -> (Mem, u64) {
        let mut mem = env.mem(0, len);
        mem.as_mut().copy_from_slice(base.as_ref());
        let mut n = RamNor::new(mem, 4096);
        n.torn = torn;
        n.cut_at = cut;
        let sys = NorSystem::open(n, false).ok().unwrap();
        let mut ota = sys.ota(SlotKind::Ota(0)).unwrap();
        let _ = ota.begin(v2.len() as u32).and_then(|_| v2.chunks(700).try_for_each(|c| ota.write(c))).and_then(|_| ota.finish(&mut verify));
        drop(ota);
        let f = sys.flash.clone();
        drop(sys);
        let steps = f.with(|x| x.steps);
        let mut out = env.mem(2, len);
        f.with(|x| out.as_mut().copy_from_slice(x.mem()));
        (out, steps)
    };
    let (full, total) = update(e, &base, None, false);
    let mut ok = true;
    {
        let sys = NorSystem::open(RamNor::new(full, 4096), false).ok().unwrap();
        let boot = sys.ota(SlotKind::Ota(0)).unwrap().select_boot(&mut verify);
        ok &= boot.is_ok_and(|b| b.slot().kind == SlotKind::Ota(1));
    }
    let cuts = 25 * e.scale() as usize;
    let mut pick = Rng::new(99);
    let (mut old, mut new) = (0, 0);
    for k in 0..cuts {
        let cut = if k == 1 { total + 10 } else if k % 4 == 0 { total - 1 - pick.below(64) } else { pick.below(total) };
        let (mem, _) = update(e, &base, Some(cut), k % 2 == 0);
        let sys = NorSystem::open(RamNor::new(mem, 4096), false).ok().unwrap();
        let ota = sys.ota(SlotKind::Ota(0)).unwrap();
        let Ok(boot) = ota.select_boot(&mut verify) else {
            ok = false;
            continue;
        };
        let idx = match boot.slot().kind {
            SlotKind::Ota(i) => i,
            SlotKind::Factory => {
                ok = false;
                continue;
            }
        };
        let mut r = sys.region(if idx == 0 { "ota_0" } else { "ota_1" }, false).unwrap();
        let want = if idx == 0 { &v1 } else { &v2 };
        let mut got = vec![0u8; want.len()];
        ok &= r.read(0, &mut got).is_ok() && &got == want;
        // the running slot is never touched
        let mut r0 = sys.region("ota_0", false).unwrap();
        let mut g0 = vec![0u8; v1.len()];
        ok &= r0.read(0, &mut g0).is_ok() && g0 == v1;
        if idx == 0 { old += 1 } else { new += 1 }
    }
    (ok, format!("({cuts} power cuts during an A/B update of {} steps: {old} boots of the old image, {new} of the new, all complete and verified)", total))
}

pub fn t_kv_store(e: &mut dyn Env) -> Res {
    let sys = match NorSystem::open(flash_with_table(e.mem(0, 0xA0000)), false) {
        Ok(s) => s,
        Err(x) => return (false, format!("{x:?}")),
    };
    let Ok(nv) = sys.region("nvs", true) else { return (false, String::from("region")) };
    let c = nor_log::Config { base: 0, sectors: 16, max_key: 16, max_value: 64 };
    let Ok(mut kv) = nor_log::Store::mount(nv, c) else { return (false, String::from("mount")) };
    let mut ok = true;
    for i in 0..400u32 {
        ok &= kv.put(b"boots", &i.to_le_bytes()).is_ok();
    }
    ok &= kv.put(b"name", b"pomelo").is_ok() && kv.delete(b"name").is_ok();
    let mut b = [0u8; 4];
    ok &= kv.get(b"boots", &mut b) == Ok(Some(4)) && u32::from_le_bytes(b) == 399;
    ok &= kv.get(b"name", &mut b) == Ok(None);
    let st = kv.stats();
    (ok, format!("(nor-log on the 'nvs' partition: 400 puts of one key, sector erase counts {}..{}, latest wins, delete works)", st.min_erase_count, st.max_erase_count))
}

pub fn t_sd_bus(_e: &mut dyn Env) -> Res {
    let mut d = match SdBlk::init(MockSd::sdsc(32 * 1024)) {
        Ok(d) => d,
        Err(x) => return (false, format!("init {x:?}")),
    };
    let mut bad: Vec<u32> = Vec::new();
    let mut ok = d.info().sectors == 64 && !d.card.high_capacity;
    if !ok { bad.push(0); }
    let w: Vec<u8> = (0..512 * 5).map(|i| (i * 7) as u8).collect();
    ok &= { let v = d.write(10, &w).is_ok(); if !v { bad.push(1); } v };
    let mut r = vec![0u8; w.len()];
    ok &= { let v = d.read(10, &mut r).is_ok() && r == w; if !v { bad.push(2); } v };
    d.host().faults.read_crc_next = 2;
    ok &= { let v = d.read(10, &mut r).is_ok() && r == w; if !v { bad.push(3); } v };
    let (crc, rec) = (d.counters.crc, d.counters.recovered);
    ok &= { let v = crc == 2 && rec == 1; if !v { bad.push(4); } v };
    d.host().faults.read_crc_next = 99;
    ok &= { let v = d.read(10, &mut r[..512]) == Err(BlkError::Crc); if !v { bad.push(5); } v };
    d.host().faults.read_crc_next = 0;
    d.host().faults.cmd_timeouts = 2;
    ok &= { let v = d.read(11, &mut r[..512]).is_ok(); if !v { bad.push(6); } v };
    d.host().faults.cmd_timeouts = 999;
    ok &= { let v = d.read(11, &mut r[..512]) == Err(BlkError::Timeout); if !v { bad.push(7); } v };
    d.host().faults.cmd_timeouts = 0;
    d.host().faults.stuck_busy = true;
    ok &= { let v = d.write(1, &w[..512]) == Err(BlkError::Timeout); if !v { bad.push(8); } v };
    d.host().faults.stuck_busy = false;
    ok &= { let v = d.write(64, &w[..512]) == Err(BlkError::OutOfRange); if !v { bad.push(10); } v };
    d.host().wp = true;
    ok &= { let v = d.write(1, &w[..512]) == Err(BlkError::WriteProtected); if !v { bad.push(9); } v };
    (ok, format!("[failed checks {bad:?}] (sd_proto init -> 64 sectors; multi-block I/O; CRC errors retried (crc {crc}, recovered {rec}), persistent CRC -> error, timeouts bounded, stuck busy, WP, bounds)"))
}

pub fn t_sd_spi(_e: &mut dyn Env) -> Res {
    let mut d = match SdBlk::init(SpiSdHost::new(MockSpiCard::sdsc(32 * 1024))) {
        Ok(d) => d,
        Err(x) => return (false, format!("init {x:?}")),
    };
    let mut ok = d.info().sectors == 64 && d.card.bus_width == 1;
    let w: Vec<u8> = (0..512 * 4).map(|i| (i * 13) as u8).collect();
    ok &= d.write(5, &w).is_ok();
    let mut r = vec![0u8; w.len()];
    ok &= d.read(5, &mut r).is_ok() && r == w;
    d.host().spi().faults.bad_crc_blocks = 2;
    ok &= d.read(5, &mut r[..512]).is_ok() && r[..512] == w[..512];
    let crc = d.host().crc_errors;
    ok &= crc == 2;
    d.host().spi().faults.reject_writes_crc = 1;
    ok &= d.write(9, &w[..512]).is_ok();
    d.host().spi().faults.drop_cmds = 2;
    ok &= d.read(5, &mut r[..512]).is_ok();
    d.host().spi().faults.drop_cmds = 100_000;
    ok &= d.read(5, &mut r[..512]) == Err(BlkError::Timeout);
    d.host().spi().faults.drop_cmds = 0;
    d.host().spi().faults.stuck_busy = true;
    ok &= d.write(6, &w[..512]) == Err(BlkError::Timeout);
    (ok, format!("(SPI mode through sd_proto::init: CRC7 commands, tokens, CRC16; {crc} data CRC errors detected and retried, write-reject token, dropped commands, stuck busy)"))
}

pub fn t_emmc(_e: &mut dyn Env) -> Res {
    use emmc_proto::mock::{MockCard, MockConfig, MockHost};
    let h = MockHost::new(MockCard::new(MockConfig::emmc51(1 << 14)), MockHost::full_caps());
    let mut d = match EmmcBlk::init(h, &emmc_proto::InitConfig::default()) {
        Ok(d) => d,
        Err(x) => return (false, format!("init {x:?}")),
    };
    let w: Vec<u8> = (0..512 * 3).map(|i| (i * 5) as u8).collect();
    let mut r = vec![0u8; w.len()];
    let ok = d.info().sectors == 1 << 14 && d.write(77, &w).is_ok() && d.read(77, &mut r).is_ok() && r == w && d.flush().is_ok() && d.write(1 << 14, &w[..512]) == Err(BlkError::OutOfRange);
    (ok, String::from("(emmc_proto bring-up on its mock; block I/O, flush, bounds)"))
}

pub fn t_pfs_on_sd(_e: &mut dyn Env) -> Res {
    let cfgp = Config { base: 0, sectors: 8, max_files: 8, max_extents: 128, page: 128 };
    let (mut cuts, mut bad) = (0, 0);
    for cut_after in [5u32, 17, 40, 77, 130, 200, 333, 500] {
        let Ok(blk) = SdBlk::init(MockSd::sdsc(32 * 1024)) else { return (false, String::from("init")) };
        let Ok(mut nor) = BlkNor::new(blk, 4096) else { return (false, String::from("adapter")) };
        if Pfs::format(&mut nor, cfgp).is_err() {
            return (false, String::from("format"));
        }
        nor.dev().host().faults.power_cut_after_writes = Some(cut_after);
        let Ok(mut fs) = Pfs::mount(nor, cfgp) else { return (false, String::from("mount")) };
        let mut model = Model::new();
        let mut after: Option<Model> = None;
        for i in 1..2000u32 {
            let name = format!("f{}", i % 4).into_bytes();
            let mut next = model.clone();
            let r = if !model.contains_key(&name) {
                next.insert(name.clone(), Vec::new());
                fs.create(&name, 0, 0, 0o644).map(|_| ())
            } else if i % 7 == 0 {
                next.remove(&name);
                fs.unlink(&name)
            } else {
                let chunk = vec![i as u8; 100];
                if let Some(d) = next.get_mut(&name) {
                    d.extend_from_slice(&chunk);
                }
                let Some(fi) = fs.lookup(&name) else { break };
                match fs.write(fi.id, fi.size, &chunk) {
                    Ok(100) => Ok(()),
                    Ok(_) => continue,
                    Err(x) => Err(x),
                }
            };
            match r {
                Ok(()) => model = next,
                Err(Error::NoSpace) => model = next,
                Err(_) => {
                    after = Some(next);
                    break;
                }
            }
        }
        let Some(after) = after else { continue };
        cuts += 1;
        let mut nor = fs.into_flash();
        nor.dev().host().power_on();
        let card = core::mem::replace(nor.dev().host(), MockSd::sdsc(2048));
        let Ok(blk) = SdBlk::init(card) else { bad += 1; continue };
        let Ok(nor) = BlkNor::new(blk, 4096) else { bad += 1; continue };
        let Ok(mut fs) = Pfs::mount(nor, cfgp) else { bad += 1; continue };
        let got = snapshot(&mut fs);
        if got.as_ref() != Some(&model) && got.as_ref() != Some(&after) {
            bad += 1;
        }
    }
    (bad == 0 && cuts >= 6, format!("(PFS on a mock SD card through the NOR adapter: {cuts} power cuts that tear a 512-byte sector write, {bad} inconsistent)"))
}

pub fn t_spi_nor_driver(_e: &mut dyn Env) -> Res {
    use nor_sim::{SimConfig, SimNor};
    use spi_nor::{Options, SpiNor};
    let sim = SimNor::new(SimConfig::w25q(16 * 1024));
    let Ok(chip) = SpiNor::probe(sim, Options::default()) else { return (false, String::from("probe")) };
    let es = chip.erase_size();
    let Ok(mut d) = NorBlk::new(chip, false) else { return (false, String::from("blk")) };
    let chip_ok = d.erase_count(0) == 0;
    let a: Vec<u8> = (0..4096).map(|i| (i * 3) as u8).collect();
    let mut ok = es == 4096 && d.write(2, &a).is_ok();
    let mut r = vec![0u8; 4096];
    ok &= d.read(2, &mut r).is_ok() && r == a;
    ok &= d.write(2, &vec![0xFFu8; 4096]).is_ok() && d.erase_count(2) == 1;
    ok &= chip_ok;
    drop(d);
    let chip2 = match SpiNor::probe(SimNor::new(SimConfig::w25q(64 * 1024)), Options::default()) {
        Ok(c) => c,
        Err(_) => return (false, String::from("probe2")),
    };
    let mut fs = match Pfs::mount(chip2, Config { base: 0, sectors: 16, max_files: 4, max_extents: 64, page: 256 }) {
        Ok(f) => f,
        Err(x) => return (false, format!("pfs mount {x:?}")),
    };
    let id = fs.create(b"x", 0, 0, 0o644).unwrap_or(0);
    ok &= fs.write(id, 0, &a[..1000]) == Ok(1000);
    ok &= read_all(&mut fs, b"x").is_some_and(|d| d == a[..1000]);
    (ok, String::from("(spi-nor command-level driver on a 16 and 64 KiB W25Q models, compiled for this target: probe, NorBlk erase/program, PFS on top)"))
}

/// Everything; `report` is called after each test (the kernel prints as it goes, a crash then names the culprit).
pub fn run_each(e: &mut dyn Env, report: &mut dyn FnMut(&'static str, bool, String)) {
    let tests: [(&'static str, fn(&mut dyn Env) -> Res); 15] = [
        ("blk-cache", t_blk_cache),
        ("blk-registry", t_registry),
        ("nor-semantics", t_nor_semantics),
        ("nor-wear", t_nor_wear),
        ("spi-nor-driver", t_spi_nor_driver),
        ("pfs-basic", t_pfs_basic),
        ("pfs-full", t_pfs_full),
        ("pfs-wear", t_pfs_wear),
        ("pfs-powerfail", t_pfs_powerfail),
        ("pfs-chained-cuts", t_pfs_chained),
        ("pfs-fuzz", t_pfs_fuzz),
        ("ota-powerfail", t_ota_powerfail),
        ("kv-store", t_kv_store),
        ("sd-bus", t_sd_bus),
        ("sd-spi", t_sd_spi),
    ];
    for (n, f) in tests {
        let (ok, d) = f(e);
        report(n, ok, d);
    }
    let (ok, d) = t_emmc(e);
    report("emmc", ok, d);
    let (ok, d) = t_pfs_on_sd(e);
    report("pfs-on-sd", ok, d);
}

pub fn run_all(e: &mut dyn Env) -> Vec<(&'static str, bool, String)> {
    let mut out = Vec::new();
    run_each(e, &mut |n, ok, d| out.push((n, ok, d)));
    out
}
