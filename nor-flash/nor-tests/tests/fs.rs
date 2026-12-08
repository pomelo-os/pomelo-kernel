use nor_core::Error;
use nor_log::fs::*;
use nor_log::Config;
use nor_sim::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

const CHUNK: usize = 32;
fn cfg() -> FsConfig {
    FsConfig { store: Config { base: 0, sectors: 8, max_key: 16, max_value: 48 }, chunk: CHUNK as u16 }
}
fn sim() -> SimNor {
    SimNor::new(SimConfig::small(4096, 512, 64))
}

#[derive(Clone, Debug)]
enum F {
    Write(&'static str, Vec<u8>),
    Remove(&'static str),
}
type M = BTreeMap<String, Vec<u8>>;

fn apply(m: &mut M, f: &F) {
    match f {
        F::Write(n, d) => {
            m.insert(n.to_string(), d.clone());
        }
        F::Remove(n) => {
            m.remove(*n);
        }
    }
}

fn genw(seed: u64, n: usize) -> Vec<F> {
    let names = ["a", "bb", "ccc", "dddd"];
    let mut r = Rng::new(seed);
    (0..n)
        .map(|i| {
            let name = names[r.below(4) as usize];
            if r.below(5) == 0 {
                F::Remove(name)
            } else {
                let len = if r.below(6) == 0 { 0 } else { r.below(130) as usize };
                let mut d = vec![0u8; len];
                r.fill(&mut d);
                if len > 0 {
                    d[0] = i as u8;
                }
                F::Write(name, d)
            }
        })
        .collect()
}

fn do_f(fs: &mut Fs<SimNor>, f: &F) -> nor_core::Result<()> {
    match f {
        F::Write(n, d) => fs.write(n.as_bytes(), d),
        F::Remove(n) => match fs.remove(n.as_bytes()) {
            Err(Error::NotFound) => Ok(()),
            r => r,
        },
    }
}

fn state(fs: &mut Fs<SimNor>) -> M {
    let mut names = Vec::new();
    fs.list(|n| names.push(n.to_vec())).unwrap();
    let mut m = M::new();
    for n in names {
        let size = fs.size(&n).unwrap().unwrap() as usize;
        let mut buf = vec![0u8; size + 5];
        let got = fs.read(&n, 0, &mut buf).unwrap();
        assert_eq!(got, size);
        m.insert(String::from_utf8(n).unwrap(), buf[..size].to_vec());
    }
    m
}

/// live keys must be exactly: one meta per file + its chunks (no orphans after mount)
fn assert_no_orphans(fs: &mut Fs<SimNor>, m: &M) {
    let expect: usize = m.values().map(|d| 1 + d.len().div_ceil(CHUNK)).sum();
    let n = fs.store().for_each_live(|_, _| {}).unwrap() as usize;
    assert_eq!(n, expect, "orphan or missing records");
}

fn models(w: &[F]) -> Vec<M> {
    let mut v = vec![M::new()];
    for f in w {
        let mut m = v.last().unwrap().clone();
        apply(&mut m, f);
        v.push(m);
    }
    v
}

fn run(sim: SimNor, w: &[F], from: usize) -> (SimNor, Option<usize>) {
    let mut fs = match Fs::mount(sim, cfg()) {
        Ok(f) => f,
        Err(Error::PowerLoss) => unreachable!(),
        Err(e) => panic!("mount {e:?}"),
    };
    for (i, f) in w.iter().enumerate().skip(from) {
        match do_f(&mut fs, f) {
            Ok(()) => {}
            Err(Error::PowerLoss) => return (fs.into_flash(), Some(i)),
            Err(e) => panic!("op {i} {f:?}: {e:?}"),
        }
    }
    // post-commit cleanup swallows I/O errors by design: a cut there shows up only as a dead chip
    let sim = fs.into_flash();
    if !sim.is_powered() {
        return (sim, Some(w.len() - 1));
    }
    (sim, None)
}

#[test]
fn basic_file_ops() {
    let mut fs = Fs::mount(sim(), cfg()).unwrap();
    assert_eq!(fs.size(b"x").unwrap(), None);
    let data: Vec<u8> = (0..100u8).collect();
    fs.write(b"x", &data).unwrap();
    assert_eq!(fs.size(b"x").unwrap(), Some(100));
    let mut b = [0u8; 100];
    assert_eq!(fs.read(b"x", 0, &mut b).unwrap(), 100);
    assert_eq!(&b[..], &data[..]);
    let mut c = [0u8; 10];
    assert_eq!(fs.read(b"x", 95, &mut c).unwrap(), 5);
    assert_eq!(&c[..5], &data[95..]);
    assert_eq!(fs.read(b"x", 100, &mut c).unwrap(), 0);
    assert_eq!(fs.read(b"x", 31, &mut c).unwrap(), 10); // crosses a chunk boundary
    assert_eq!(&c[..], &data[31..41]);
    assert_eq!(fs.read(b"nope", 0, &mut c), Err(Error::NotFound));
    fs.write(b"x", b"short").unwrap();
    assert_eq!(fs.size(b"x").unwrap(), Some(5));
    fs.write(b"empty", b"").unwrap();
    assert_eq!(fs.size(b"empty").unwrap(), Some(0));
    let mut names = vec![];
    assert_eq!(fs.list(|n| names.push(n.to_vec())).unwrap(), 2);
    names.sort();
    assert_eq!(names, vec![b"empty".to_vec(), b"x".to_vec()]);
    fs.remove(b"x").unwrap();
    assert_eq!(fs.remove(b"x"), Err(Error::NotFound));
    assert_eq!(fs.write(b"", b"x"), Err(Error::InvalidArg));
    assert_eq!(fs.write(b"has space", b"x"), Err(Error::InvalidArg));
    assert_eq!(fs.write(b"toolongname", b"x"), Err(Error::InvalidArg));
    let mut m = M::new();
    m.insert("empty".into(), vec![]);
    assert_no_orphans(&mut fs, &m);
    fs.store().audit().unwrap();
}

#[test]
fn model_with_many_rewrites() {
    let w = genw(5, 300);
    let ms = models(&w);
    let mut fs = Fs::mount(sim(), cfg()).unwrap();
    for (i, f) in w.iter().enumerate() {
        do_f(&mut fs, f).unwrap_or_else(|e| panic!("op {i} {f:?} {e:?}"));
        if i % 10 == 0 {
            assert_eq!(state(&mut fs), ms[i + 1]);
        }
    }
    assert_no_orphans(&mut fs, ms.last().unwrap());
    fs.store().audit().unwrap();
    assert!(fs.store().counters.gc_runs > 5);
}

static CUTS: AtomicU64 = AtomicU64::new(0);

fn sweep(w: &[F], torn: Torn) -> u64 {
    let ms = models(w);
    let (b, c) = run(sim(), w, 0);
    assert!(c.is_none());
    let total = b.steps_done();
    for n in 0..total {
        let mut s = sim();
        s.faults.cut_at = Some(n);
        s.faults.torn = torn;
        s.faults.seed = n;
        let (mut s, cut) = run(s, w, 0);
        let i = cut.unwrap_or_else(|| panic!("cut {n} not reached"));
        s.power_on();
        let ctx = format!("fs cut {n}/{total} {torn:?} in op {i} {:?}", w[i]);
        // mount runs cleanup (which writes); state must be before or after
        let mut fs = Fs::mount(s, cfg()).unwrap_or_else(|e| panic!("{ctx}: mount {e:?}"));
        let got = state(&mut fs);
        let after = &ms[i + 1];
        assert!(got == ms[i] || got == *after, "{ctx}: state is neither before nor after\n got {got:?}\n before {:?}\n after {after:?}", ms[i]);
        assert_no_orphans(&mut fs, &got);
        fs.store().audit().unwrap_or_else(|e| panic!("{ctx}: audit {e:?}"));
        assert_eq!(fs.cleanup().unwrap(), 0);
        // finish the workload
        let (s2, cut2) = run(fs.into_flash(), w, i);
        assert!(cut2.is_none(), "{ctx}");
        let mut fs = Fs::mount(s2, cfg()).unwrap();
        assert_eq!(&state(&mut fs), ms.last().unwrap(), "{ctx}: final");
        assert_no_orphans(&mut fs, ms.last().unwrap());
        CUTS.fetch_add(1, Ordering::Relaxed);
    }
    total
}

#[test]
fn fs_exhaustive_power_fail_clean() {
    let w = genw(11, 40);
    let n = sweep(&w, Torn::Clean);
    println!("fs clean cut points: {n}");
}

#[test]
fn fs_exhaustive_power_fail_torn() {
    let w = genw(12, 40);
    let n = sweep(&w, Torn::Random);
    println!("fs torn cut points: {n}");
}
