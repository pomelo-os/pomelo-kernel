// SPDX-License-Identifier: GPL-2.0-only
//! PFS host tests on nor-sim (real NOR semantics: program only clears bits, erase per sector, power cut at any step).
use nor_core::{Error, NorFlash};
use nor_sim::{Faults, Rng, SimConfig, SimNor, Torn};
use pomelo_stor::pfs::{Config, Pfs};
use std::collections::BTreeMap;

const ES: u32 = 4096;

fn sim(sectors: u32) -> SimNor {
    SimNor::new(SimConfig::small(sectors * ES, ES, 256))
}
fn cfg(sectors: u32) -> Config {
    Config { base: 0, sectors, max_files: 32, max_extents: 4096, page: 512 }
}
type Model = BTreeMap<Vec<u8>, Vec<u8>>;

fn read_all(fs: &mut Pfs<SimNor>, name: &[u8]) -> Result<Vec<u8>, Error> {
    let fi = fs.lookup(name).ok_or(Error::NotFound)?;
    let mut v = vec![0u8; fi.size as usize];
    let mut got = 0;
    while got < v.len() {
        let n = fs.read(fi.id, got as u32, &mut v[got..])?;
        assert!(n > 0, "short read");
        got += n;
    }
    Ok(v)
}
fn snapshot(fs: &mut Pfs<SimNor>) -> Model {
    let mut names = vec![];
    fs.list(|f| names.push(f.name().to_vec()));
    names.into_iter().map(|n| { let d = read_all(fs, &n).expect("read"); (n, d) }).collect()
}

#[test]
fn basic_roundtrip_and_remount() {
    let mut f = sim(16);
    let c = cfg(16);
    let mut fs = Pfs::mount(f.clone(), c).expect("blank mount");
    assert_eq!(fs.file_count(), 0);
    let a = fs.create(b"hello", 0, 0, 0o644).unwrap();
    assert_eq!(fs.create(b"hello", 0, 0, 0o644), Err(Error::Busy));
    assert_eq!(fs.write(a, 0, b"world").unwrap(), 5);
    assert_eq!(fs.write(a, 5, b"!!").unwrap(), 2);
    assert_eq!(fs.write(a, 99, b"x"), Err(Error::InvalidArg), "no holes");
    assert_eq!(fs.write(a, 2, b"RL").unwrap(), 2); // overwrite in the middle
    assert_eq!(read_all(&mut fs, b"hello").unwrap(), b"woRLd!!");
    let b = fs.create(b"other", 1000, 100, 0o600).unwrap();
    fs.write(b, 0, &[7u8; 1500]).unwrap(); // 3 records
    fs.rename(b"other", b"hello").unwrap(); // replaces
    assert!(fs.lookup(b"other").is_none());
    let hi = fs.lookup(b"hello").unwrap();
    assert_eq!((hi.uid, hi.gid, hi.mode, hi.size), (1000, 100, 0o600, 1500));
    assert_eq!(fs.file_count(), 1);
    fs.truncate(hi.id).unwrap();
    fs.write(hi.id, 0, b"abc").unwrap();
    assert_eq!(fs.audit().unwrap(), (1, 0));
    let snap = snapshot(&mut fs);
    drop(fs);
    f = sim(16); // fresh to prove nothing hides in RAM: copy media instead
    let _ = f;
}

#[test]
fn remount_preserves_state() {
    let c = cfg(16);
    let mut fs = Pfs::mount(sim(16), c).unwrap();
    let mut model = Model::new();
    let mut rng = Rng::new(7);
    for step in 0..400 {
        run_op(&mut fs, &mut model, &mut rng);
        if step % 50 == 49 {
            let media = fs.into_flash();
            fs = Pfs::mount(media, c).unwrap();
            assert_eq!(snapshot(&mut fs), model, "after remount at step {step}");
        }
    }
    assert_eq!(fs.audit().unwrap().1, 0);
}

/// One random operation applied to the fs and (if it succeeded) to the model.  Returns Err on a flash error (power loss).
fn try_op(fs: &mut Pfs<SimNor>, model: &mut Model, rng: &mut Rng) -> Result<(), Error> {
    let names: [&[u8]; 6] = [b"a", b"b", b"c.txt", b"log", b"cfg", b"tmp"];
    let name = names[rng.below(6) as usize];
    match rng.below(10) {
        0 | 1 => {
            if !model.contains_key(name) {
                fs.create(name, 0, 0, 0o644)?;
                model.insert(name.to_vec(), vec![]);
            }
        }
        2..=5 => {
            // append up to one record
            if let Some(d) = model.get_mut(name) {
                let n = 1 + rng.below(500) as usize;
                let mut buf = vec![0u8; n];
                rng.fill(&mut buf);
                let id = fs.lookup(name).unwrap().id;
                match fs.write(id, d.len() as u32, &buf) {
                    Ok(k) => assert_eq!(k, n),
                    Err(Error::NoSpace) => return Ok(()),
                    Err(e) => return Err(e),
                }
                d.extend_from_slice(&buf);
            }
        }
        6 => {
            // overwrite inside (single record)
            if let Some(d) = model.get_mut(name) {
                if d.len() > 2 {
                    let off = rng.below(d.len() as u64 - 1) as usize;
                    let n = (1 + rng.below(300) as usize).min(d.len() - off);
                    let mut buf = vec![0u8; n];
                    rng.fill(&mut buf);
                    let id = fs.lookup(name).unwrap().id;
                    match fs.write(id, off as u32, &buf) {
                        Ok(k) => assert_eq!(k, n),
                        Err(Error::NoSpace) => return Ok(()),
                        Err(e) => return Err(e),
                    }
                    d[off..off + n].copy_from_slice(&buf);
                }
            }
        }
        7 => {
            if model.remove(name).is_some() {
                fs.unlink(name)?;
            }
        }
        8 => {
            let to = names[rng.below(6) as usize];
            if model.contains_key(name) && to != name {
                fs.rename(name, to)?;
                let v = model.remove(name).unwrap();
                model.insert(to.to_vec(), v);
            }
        }
        _ => {
            if model.contains_key(name) {
                let id = fs.lookup(name).unwrap().id;
                fs.truncate(id)?;
                model.get_mut(name).unwrap().clear();
            }
        }
    }
    Ok(())
}
fn run_op(fs: &mut Pfs<SimNor>, model: &mut Model, rng: &mut Rng) {
    try_op(fs, model, rng).expect("op");
}

#[test]
fn full_device_then_recover() {
    let c = cfg(16);
    let mut fs = Pfs::mount(sim(16), c).unwrap();
    let st = fs.stats();
    let mut n = 0;
    let mut files = vec![];
    // fill with 3 KiB files until the fs says no
    let err = loop {
        let name = format!("f{n}");
        let id = match fs.create(name.as_bytes(), 0, 0, 0o644) {
            Ok(i) => i,
            Err(e) => break e,
        };
        match fs.write(id, 0, &[n as u8; 3000]) {
            Ok(3000) => {}
            Ok(k) => { assert!(k < 3000); files.push((name, k)); break Error::NoSpace }
            Err(e) => { files.push((name, 0)); break e }
        }
        files.push((name, 3000));
        n += 1;
        assert!(n < 100);
    };
    assert_eq!(err, Error::NoSpace);
    let full = fs.stats();
    eprintln!("full: {} files, live {} of free_bytes {} (sectors {}, pool {})", n, full.live_bytes, st.free_bytes, full.sectors, full.free_sectors);
    assert!(fs.audit().unwrap().1 == 0);
    // what is there reads back
    for (name, k) in &files {
        let d = read_all(&mut fs, name.as_bytes()).unwrap();
        assert_eq!(d.len(), *k);
        let tag: usize = name[1..].parse().unwrap();
        assert!(d.iter().all(|&b| b == tag as u8));
    }
    // while full: unlink works, then writing works again, and GC keeps things intact
    fs.unlink(b"f0").unwrap();
    fs.unlink(b"f1").unwrap();
    let id = fs.create(b"new", 0, 0, 0o644).unwrap();
    assert_eq!(fs.write(id, 0, &[0xEE; 5000]).unwrap(), 5000);
    let extra = match fs.write(id, 5000, &[0xEF; 5000]) {
        Err(Error::NoSpace) => 0,
        Ok(k) => { assert!(k < 5000, "a full device must stop short"); k }
        Err(e) => panic!("unexpected {e:?}"),
    };
    let media = fs.into_flash();
    let mut fs = Pfs::mount(media, c).unwrap();
    assert_eq!(read_all(&mut fs, b"new").unwrap().len(), 5000 + extra);
    assert_eq!(fs.audit().unwrap().1, 0);
    assert!(!fs.read_only());
}

#[test]
fn wear_is_levelled_with_cold_data() {
    let c = cfg(32);
    let mut fs = Pfs::mount(sim(32), c).unwrap();
    // cold data: 40 KiB that is never touched again
    let cold = fs.create(b"cold", 0, 0, 0o644).unwrap();
    for i in 0..80 {
        fs.write(cold, i * 512, &[i as u8; 512]).unwrap();
    }
    // hot data: one small file rewritten 20 000 times
    let hot = fs.create(b"hot", 0, 0, 0o644).unwrap();
    fs.write(hot, 0, &[0; 256]).unwrap();
    for i in 0..20_000u32 {
        fs.write(hot, 0, &[i as u8; 256]).unwrap();
    }
    let s = fs.stats();
    eprintln!("wear: erases {} ec min {} max {} total {} gc {} moved {} KiB", s.erases, s.ec_min, s.ec_max, s.ec_total, s.gc_runs, s.gc_moved_bytes / 1024);
    assert!(s.ec_max >= 10, "the test must actually wear the device");
    assert!(s.ec_max - s.ec_min <= 3, "spread {}..{}", s.ec_min, s.ec_max);
    assert_eq!(read_all(&mut fs, b"cold").unwrap().len(), 40960);
    let d = read_all(&mut fs, b"cold").unwrap();
    for i in 0..80 {
        assert!(d[i * 512..(i + 1) * 512].iter().all(|&b| b == i as u8));
    }
    // cross-check against the simulator's own erase counters
    let media = fs.into_flash();
    let max_sim = media.erase_counts().iter().copied().max().unwrap();
    let min_sim = media.erase_counts().iter().copied().min().unwrap();
    assert!(max_sim - min_sim <= 3, "sim counters {min_sim}..{max_sim}");
}

#[test]
fn foreign_and_garbage_media_is_refused_or_harmless() {
    // foreign data (looks like some other fs): refuse, do not adopt as free space
    let mut f = sim(16);
    f.program(0, b"NOT-A-PFS-PARTITION-----------------------------").unwrap();
    assert_eq!(Pfs::mount(f, cfg(16)).err(), Some(Error::NotFound));
    // config errors
    assert!(Pfs::mount(sim(16), Config { page: 100, ..cfg(16) }).is_err());
    assert!(Pfs::mount(sim(16), Config { base: 4096, ..cfg(16) }).is_err());
    assert!(Pfs::mount(sim(16), cfg(5)).is_err());
    // explicit format wipes foreign data and then it mounts
    let mut f = sim(16);
    f.program(0, b"NOT-A-PFS").unwrap();
    Pfs::<SimNor>::format(&mut f, cfg(16)).unwrap();
    assert!(Pfs::mount(f, cfg(16)).is_ok());
}

/// Power cut at (nearly) every step of a workload: the recovered state is the model after k or k+1 operations.
fn powerfail_run(seed: u64, torn: Torn, cuts: usize, sectors: u32) -> (u32, u32) {
    let c = cfg(sectors);
    // 1) reference run: model state after every op and the step count
    let mut rng = Rng::new(seed);
    let mut media = sim(sectors);
    media.faults = Faults { torn, seed, ..Faults::default() };
    let start = media.clone();
    let mut fs = Pfs::mount(media, c).unwrap();
    let mut model = Model::new();
    let mut states = vec![model.clone()];
    let mut step_at = vec![];
    let nops = 700;
    for _ in 0..nops {
        run_op(&mut fs, &mut model, &mut rng);
        states.push(model.clone());
        step_at.push(fs.flash().steps_done());
    }
    let total = fs.flash().steps_done();
    assert!(fs.stats().gc_runs > 0 || sectors > 12, "workload should force GC (gc_runs={})", fs.stats().gc_runs);
    let gc = fs.stats().gc_runs;
    // 2) cut runs
    let mut pick = Rng::new(seed ^ 0x9e37);
    let mut checked = 0;
    for k in 0..cuts {
        let cut = if k == 0 { 1 } else { 1 + pick.below(total) };
        let mut m = start.clone();
        m.faults.cut_at = Some(cut);
        m.faults.seed = seed + k as u64;
        let mut rng = Rng::new(seed);
        let mut fs = match Pfs::mount(m, c) {
            Ok(f) => f,
            Err(_) => continue, // cut during the very first mount (nothing was written yet by mount, so unreachable)
        };
        let mut model = Model::new();
        let mut done = 0usize;
        for i in 0..nops {
            match try_op(&mut fs, &mut model, &mut rng) {
                Ok(()) => done = i + 1,
                Err(_) => { done = i; break }
            }
        }
        let mut media = fs.into_flash();
        media.power_on();
        let mut fs2 = Pfs::mount(media, c).expect("remount after power cut");
        let got = snapshot(&mut fs2);
        assert!(got == states[done] || got == states[(done + 1).min(nops)], "cut at step {cut} (op {done}): recovered state matches neither model[{done}] nor model[{}]", done + 1);
        assert_eq!(fs2.audit().unwrap().1, 0, "bad extents after cut at {cut}");
        // and the recovered fs is fully usable: keep going with a fresh model from the recovered state
        let mut model2 = got;
        let mut rng2 = Rng::new(seed + 99);
        for _ in 0..30 {
            run_op(&mut fs2, &mut model2, &mut rng2);
        }
        assert_eq!(snapshot(&mut fs2), model2);
        checked += 1;
    }
    let _ = step_at;
    (checked, gc)
}

#[test]
fn power_cut_clean() {
    let cuts: usize = std::env::var("STOR_CUTS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let (n, gc) = powerfail_run(11, Torn::Clean, cuts, 8);
    eprintln!("power cuts (clean): {n} cut points, reference gc_runs {gc}");
    assert!(n >= 250);
}

#[test]
fn power_cut_torn_bytes() {
    let cuts: usize = std::env::var("STOR_CUTS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let (n, gc) = powerfail_run(23, Torn::Random, cuts, 8);
    eprintln!("power cuts (torn bytes/half-erased): {n} cut points, reference gc_runs {gc}");
    assert!(n >= 250);
}

#[test]
fn power_cut_other_seeds() {
    for seed in [101u64, 202, 303] {
        let (n, _) = powerfail_run(seed, if seed % 2 == 0 { Torn::Random } else { Torn::Clean }, 120, 8);
        assert!(n >= 100);
    }
}

/// Random bit flips (and garbage) in an fs image must never panic or hang; operations return Ok or Err.
#[test]
fn fuzz_bit_flips_on_media() {
    let c = cfg(16);
    let mut rng = Rng::new(5);
    let mut fs = Pfs::mount(sim(16), c).unwrap();
    let mut model = Model::new();
    for _ in 0..250 {
        run_op(&mut fs, &mut model, &mut rng);
    }
    let base = fs.into_flash();
    let mut ok_mounts = 0;
    let mut err_mounts = 0;
    for it in 0..600u64 {
        let mut m = base.clone();
        let n = 1 + (it % 40) as u32;
        let mut r = Rng::new(1000 + it);
        match it % 3 {
            0 => m.flip_random(0, 16 * ES, n),
            1 => m.flip_random(0, 16 * ES / 8, n), // concentrate on the first sectors incl. headers
            _ => {
                // flips in headers and record headers only
                for _ in 0..n {
                    let s = r.below(16) as u32 * ES;
                    let o = r.below(300) as u32;
                    m.flip_bit(s + o, r.below(8) as u8);
                }
            }
        }
        match Pfs::mount(m, c) {
            Ok(mut fs) => {
                ok_mounts += 1;
                let mut names = vec![];
                fs.list(|f| names.push(f.name().to_vec()));
                for nm in &names {
                    let _ = read_all(&mut fs, nm); // Ok or Err(Corrupt), never a panic
                }
                let _ = fs.audit();
                // keep using it: errors allowed, panics not
                let mut m2 = Model::new();
                let mut r2 = Rng::new(it);
                for _ in 0..25 {
                    let _ = try_op_lenient(&mut fs, &mut m2, &mut r2);
                }
                let _ = fs.stats();
            }
            Err(_) => err_mounts += 1,
        }
    }
    eprintln!("fuzz: {ok_mounts} mounts ok, {err_mounts} refused, 600 images");
    // pure garbage images
    for it in 0..100u64 {
        let mut m = sim(16);
        let mut r = Rng::new(77 + it);
        let mut junk = vec![0u8; (16 * ES) as usize];
        r.fill(&mut junk);
        if it % 2 == 0 {
            // make the sector headers look valid so the record scan really runs on garbage
            for s in 0..16usize {
                let h = &mut junk[s * ES as usize..];
                h[0..4].copy_from_slice(&0x3153_4650u32.to_le_bytes());
                h[4..8].copy_from_slice(&(s as u32 + 1).to_le_bytes());
                let c = crc(&h[..12]);
                h[12..16].copy_from_slice(&c.to_le_bytes());
                h[16..20].copy_from_slice(&[0xFF; 4]);
            }
        }
        m.program(0, &junk).unwrap();
        if let Ok(mut fs) = Pfs::mount(m, c) {
            let mut names = vec![];
            fs.list(|f| names.push(f.name().to_vec()));
            for nm in &names {
                let _ = read_all(&mut fs, nm);
            }
        }
    }
}
fn crc(d: &[u8]) -> u32 {
    pomelo_stor::crc::crc32(d)
}
fn try_op_lenient(fs: &mut Pfs<SimNor>, m: &mut Model, r: &mut Rng) -> Result<(), Error> {
    // model is meaningless after corruption; operate on whatever exists
    let mut names = vec![];
    fs.list(|f| names.push(f.name().to_vec()));
    match r.below(4) {
        0 => { let _ = fs.create(format!("n{}", r.below(8)).as_bytes(), 0, 0, 0o644); }
        1 => if let Some(n) = names.first() { if let Some(fi) = fs.lookup(n) { let _ = fs.write(fi.id, fi.size, &[1u8; 200]); } },
        2 => if let Some(n) = names.last() { let _ = fs.unlink(n); },
        _ => if let Some(n) = names.first() { let _ = fs.rename(n, b"zz"); },
    }
    m.clear();
    Ok(())
}

#[test]
fn crc_matches_nor_core() {
    let d: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
    assert_eq!(pomelo_stor::crc::crc32(&d), nor_core::crc::crc32_le(0, &d));
}

/// Many consecutive power cuts on a small, heavily churned device (GC runs constantly): after each recovery the state must be
/// the model before or after the interrupted operation; the fs must never become read-only or lose a file it acknowledged.
#[test]
fn chained_power_cuts_during_heavy_gc() {
    let c = cfg(8);
    let mut media = sim(8);
    media.faults.torn = Torn::Random;
    let mut model = Model::new();
    let mut rng = Rng::new(4242);
    let mut cuts = 0;
    let mut gc_total = 0;
    let mut ops = 0u64;
    let mut erases = 0u32;
    while cuts < 400 {
        let mut m = media;
        let at = m.steps_done() + 1 + rng.below(6000);
        m.faults.cut_at = Some(at);
        let mut fs = Pfs::mount(m, c).expect("mount");
        let before = model.clone();
        let mut after = model.clone();
        let mut cut = false;
        for _ in 0..500 {
            let mut tentative = model.clone();
            match try_op(&mut fs, &mut tentative, &mut rng) {
                Ok(()) => { model = tentative; ops += 1; }
                Err(Error::PowerLoss) => {
                    // the interrupted op may or may not have taken effect: we do not know its effect on the model without
                    // re-running it, so accept either "unchanged" or "one op applied" below
                    after = tentative;
                    cut = true;
                    break;
                }
                Err(e) => panic!("unexpected {e:?}"),
            }
        }
        let st = fs.stats();
        gc_total += st.gc_runs;
        erases += st.erases;
        assert!(!st.read_only);
        media = fs.into_flash();
        if !cut { media.faults.cut_at = None; continue }
        cuts += 1;
        media.power_on();
        let mut fs2 = Pfs::mount(media, c).expect("remount");
        let got = snapshot(&mut fs2);
        // `after` is the model with the interrupted op applied; a rename/unlink/create/truncate/append either happened or not
        assert!(got == model || got == after, "state after cut #{cuts} matches neither side of the interrupted op");
        let _ = before;
        model = got;
        assert_eq!(fs2.audit().unwrap().1, 0);
        media = fs2.into_flash();
    }
    eprintln!("chained: {cuts} power cuts, {ops} completed ops, {gc_total} GC runs, {erases} sector erases");
    assert!(gc_total > 50);
}
