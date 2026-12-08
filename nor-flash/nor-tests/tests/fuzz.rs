//! Fuzz-style tests (deterministic PRNG, no external fuzzer): random SFDP tables, random partition tables, random
//! corrupt flash images.  Properties: never panic, never read/write outside the allowed window.
use nor_core::{Error, NorFlash};
use nor_log::fs::{Fs, FsConfig};
use nor_log::Config;
use nor_part::ota::*;
use nor_part::table::*;
use nor_sim::*;
use spi_nor::*;
use std::sync::atomic::{AtomicU64, Ordering};

static ITER: AtomicU64 = AtomicU64::new(0);
fn count(n: u64) {
    ITER.fetch_add(n, Ordering::Relaxed);
}

fn mutate(r: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    match r.below(6) {
        0 => r.fill(&mut v),
        1 => v.truncate(r.below(v.len() as u64 + 1) as usize),
        _ => {
            for _ in 0..1 + r.below(8) {
                if v.is_empty() {
                    break;
                }
                let i = r.below(v.len() as u64) as usize;
                match r.below(3) {
                    0 => v[i] = r.byte(),
                    1 => v[i] ^= 1 << r.below(8),
                    _ => v[i] = [0, 0xFF, 0x80, 1][r.below(4) as usize],
                }
            }
        }
    }
    v
}

#[test]
fn fuzz_sfdp_parser() {
    let valid = build_sfdp(&SimConfig::w25q(1 << 22));
    let valid_big = build_sfdp(&SimConfig::w25q(1 << 26));
    let mut r = Rng::new(0xFEED);
    let (mut ok, mut bad) = (0u64, 0u64);
    let n = 60_000u64;
    for i in 0..n {
        let base = if i % 2 == 0 { &valid } else { &valid_big };
        let data = mutate(&mut r, base);
        let fill = if i % 3 == 0 { 0xFF } else { 0x00 };
        let res = sfdp::parse(|addr, buf| {
            for (k, b) in buf.iter_mut().enumerate() {
                *b = data.get(addr as usize + k).copied().unwrap_or(fill);
            }
            Ok(())
        });
        match res {
            Ok(p) => {
                ok += 1;
                assert!(p.capacity >= 4096 && p.page_size >= 1 && p.page_size <= p.capacity);
                let min = p.min_erase().expect("accepted table without erase type");
                for e in p.erase.iter().flatten() {
                    assert!(e.size % min.size == 0 && p.capacity % e.size == 0 && e.opcode != 0 && e.opcode != 0xFF);
                    assert!(e.max_us > 0);
                }
                assert!(p.page_prog_max_us > 0 && p.chip_erase_max_us > 0);
            }
            Err(_) => bad += 1,
        }
        // read errors propagate
        let _ = sfdp::parse(|_, _| Err(Error::Bus));
    }
    println!("sfdp fuzz: {n} tables, {ok} accepted, {bad} rejected");
    assert!(ok > 1000 && bad > 1000);
    count(n);
}

/// Records the extent of every address phase.
struct Spy {
    sim: SimNor,
    max_end: u64,
    writes: Vec<(u32, u32)>,
}
impl SpiBus for Spy {
    fn exec(&mut self, op: Op<'_>) -> nor_core::Result<()> {
        if let Some(a) = op.addr {
            let len = match &op.data {
                Data::In(b) => b.len() as u64,
                Data::Out(b) => b.len() as u64,
                Data::None => 0,
            };
            let erase_size = self.sim.config().erase.iter().find(|(_, o)| *o == op.opcode).map(|x| x.0 as u64);
            if op.opcode != 0x5A {
                let l = erase_size.unwrap_or(len);
                self.max_end = self.max_end.max(a.value as u64 + l);
                if erase_size.is_some() || op.opcode == 0x02 || op.opcode == 0x32 {
                    // erase windows are aligned down by the chip
                    let (s, e) = match erase_size {
                        Some(sz) => ((a.value as u64 / sz * sz) as u32, ((a.value as u64 / sz + 1) * sz) as u32),
                        None => (a.value, a.value.saturating_add(len as u32)),
                    };
                    self.writes.push((s, e));
                }
            }
        }
        self.sim.exec(op)
    }
    fn delay_us(&mut self, us: u32) {
        self.sim.delay_us(us)
    }
}

#[test]
fn fuzz_probe_with_random_sfdp_and_random_ops() {
    let mut r = Rng::new(0xBEEF);
    let valid = build_sfdp(&SimConfig::w25q(1 << 20));
    let (mut probed, mut ops_run) = (0u64, 0u64);
    for round in 0..2500u64 {
        let mut cfg = SimConfig::w25q(1 << 20);
        cfg.sfdp = if round % 7 == 0 { SfdpMode::None } else { SfdpMode::Raw(mutate(&mut r, &valid)) };
        let spy = Spy { sim: SimNor::new(cfg), max_end: 0, writes: vec![] };
        let opts = Options { max_read: [ReadKind::Slow, ReadKind::Fast, ReadKind::Dual122, ReadKind::Quad144][r.below(4) as usize], verify: r.below(2) == 0, ..Options::default() };
        let Ok(mut f) = SpiNor::probe(spy, opts) else { continue };
        probed += 1;
        let cap = f.params.capacity;
        for _ in 0..30 {
            let a = match r.below(5) {
                0 => r.below(cap as u64 + 8) as u32,
                1 => u32::MAX - r.below(100) as u32,
                2 => cap - r.below(300).min(cap as u64) as u32,
                _ => r.below(cap as u64) as u32,
            };
            let len = if r.below(4) == 0 { r.below(100_000) as usize } else { r.below(700) as usize };
            let mut buf = vec![0u8; len.min(20_000)];
            r.fill(&mut buf);
            let res = match r.below(5) {
                0 => f.read(a, &mut buf),
                1 | 2 => f.program(a, &buf),
                3 => f.erase(a & !0xFFF, (r.below(40) as u32) * 4096),
                _ => f.erase(a, buf.len() as u32),
            };
            ops_run += 1;
            if let Err(e) = res {
                let _ = e; // any error is fine; panics are not
            }
            // a failed or successful command never touched beyond the device the driver believes in
            let spy = f.bus();
            assert!(spy.max_end <= cap as u64, "round {round}: bus access to {} beyond capacity {cap}", spy.max_end);
        }
    }
    println!("probe fuzz: {probed} probes accepted of 2500, {ops_run} random ops");
    assert!(probed > 500);
    count(ops_run);
}

#[test]
fn fuzz_protection_ranges_hold() {
    // whatever is asked, bytes inside protected ranges never change
    let mut r = Rng::new(0xABCD);
    for round in 0..400 {
        let spy = Spy { sim: SimNor::new(SimConfig::w25q(1 << 20)), max_end: 0, writes: vec![] };
        let mut f = SpiNor::probe(spy, Options { verify: false, ..Options::default() }).unwrap();
        f.program(0, &vec![0x00; 4096]).unwrap();
        f.program(0xF0000, &vec![0x00; 4096]).unwrap();
        f.program(0x8000, &vec![0x00; 4096]).unwrap();
        f.set_bp(r.below(8) as u8, r.below(2) == 0).unwrap();
        let prot = f.protected_range().unwrap();
        let sw = (0x8000u32, 0x1000u32);
        f.sw_protect(sw.0, sw.1).unwrap();
        let snap = f.bus().sim.mem().to_vec();
        for _ in 0..40 {
            let a = r.below(1 << 20) as u32;
            let _ = match r.below(3) {
                0 => f.program(a, &[0u8; 300][..r.below(300) as usize]),
                1 => f.erase(a & !0xFFF, 4096 * r.below(20) as u32),
                _ => f.erase(0, 1 << 20),
            };
        }
        let now = f.bus().sim.mem().to_vec();
        let mut ranges = vec![(sw.0 as usize, (sw.0 + sw.1) as usize)];
        if let Some((s, e)) = prot {
            ranges.push((s as usize, e as usize));
        }
        for (s, e) in ranges {
            assert_eq!(&snap[s..e], &now[s..e], "round {round}: protected bytes changed");
        }
    }
    count(400 * 40);
}

// ---- partition tables -------------------------------------------------------------------------------------------------

fn good_table() -> Table {
    let mut t = Table::new();
    t.push(Entry::new("nvs", TYPE_DATA, SUB_DATA_NVS, 0x9000, 0x6000, 0)).unwrap();
    t.push(Entry::new("otadata", TYPE_DATA, SUB_DATA_OTA, 0xF000, 0x2000, 0)).unwrap();
    t.push(Entry::new("factory", TYPE_APP, SUB_APP_FACTORY, 0x20000, 0x40000, 0)).unwrap();
    t.push(Entry::new("ota_0", TYPE_APP, SUB_APP_OTA_MIN, 0x60000, 0x40000, 0)).unwrap();
    t.push(Entry::new("ota_1", TYPE_APP, SUB_APP_OTA_MIN + 1, 0xA0000, 0x40000, 0)).unwrap();
    t
}

fn check_valid(t: &Table, flash: u32) {
    let es = t.entries();
    for (i, e) in es.iter().enumerate() {
        assert!(e.size > 0 && e.end() <= flash as u64 && e.offset >= FIRST_FREE);
        for f in &es[..i] {
            assert!(e.end() <= f.offset as u64 || f.end() <= e.offset as u64, "overlap accepted");
        }
    }
}

#[test]
fn fuzz_partition_tables() {
    let mut r = Rng::new(0x7AB1E);
    let mut raw = [0u8; TABLE_LEN];
    good_table().to_bytes(&mut raw);
    let (mut parsed, mut valid, n) = (0u64, 0u64, 80_000u64);
    for i in 0..n {
        let data: Vec<u8> = match i % 4 {
            0 => mutate(&mut r, &raw),
            1 => {
                // noise with plausible structure
                let mut v = vec![0xFFu8; TABLE_LEN];
                let k = r.below(12) as usize;
                for e in 0..k {
                    let o = e * 32;
                    v[o] = 0xAA;
                    v[o + 1] = 0x50;
                    r.fill(&mut v[o + 2..o + 32]);
                    if r.below(2) == 0 {
                        let off = (0x9000 + r.below(0x40) * 0x1000) as u32;
                        v[o + 4..o + 8].copy_from_slice(&off.to_le_bytes());
                        v[o + 8..o + 12].copy_from_slice(&(0x1000 * (1 + r.below(8) as u32)).to_le_bytes());
                        v[o + 12] = b'p';
                        v[o + 13] = 0;
                    }
                }
                let o = k * 32;
                let sum = nor_core::md5::md5(&v[..o]);
                v[o] = 0xEB;
                v[o + 1] = 0xEB;
                v[o + 2..o + 16].fill(0xFF);
                v[o + 16..o + 32].copy_from_slice(&sum);
                v
            }
            2 => (0..TABLE_LEN).map(|_| r.byte()).collect(),
            _ => {
                let k = (r.below(10) as usize + 1) * 32;
                mutate(&mut r, &raw[..k])
            }
        };
        match Table::parse(&data, ParseOpts { require_md5: i % 5 != 0 }) {
            Ok(t) => {
                parsed += 1;
                let flash = 1u32 << (20 + r.below(5));
                if t.validate(flash).is_ok() {
                    valid += 1;
                    check_valid(&t, flash);
                    // valid tables survive a serialise/parse round trip and a Layout build never panics
                    let mut out = [0u8; TABLE_LEN];
                    t.to_bytes(&mut out);
                    let back = Table::parse(&out, ParseOpts::default()).unwrap();
                    assert_eq!(back.entries(), t.entries());
                    let _ = Layout::from_table(&t, true);
                    for k in 0..t.len() {
                        let mut sim = SimNor::new(SimConfig::small(1 << 20, 4096, 256));
                        let _ = t.open(&mut sim, k, false).map(|mut p| {
                            let mut b = [0u8; 4];
                            let _ = p.read(p.capacity(), &mut b);
                        });
                    }
                }
            }
            Err(_) => {}
        }
    }
    println!("partition fuzz: {n} buffers, {parsed} parsed, {valid} fully valid");
    assert!(parsed > 5000 && valid > 500);
    count(n);
}

/// A flash wrapper that fails the test if a write lands outside `allowed` (and reads beyond the device).
struct Window {
    sim: SimNor,
    allowed: Vec<(u32, u32)>,
    writes: u64,
}
impl NorFlash for Window {
    fn capacity(&self) -> u32 {
        self.sim.capacity()
    }
    fn erase_size(&self) -> u32 {
        self.sim.erase_size()
    }
    fn read(&mut self, a: u32, b: &mut [u8]) -> nor_core::Result<()> {
        assert!(a as u64 + b.len() as u64 <= self.sim.capacity() as u64, "read out of device");
        self.sim.read(a, b)
    }
    fn program(&mut self, a: u32, d: &[u8]) -> nor_core::Result<()> {
        self.writes += 1;
        let e = a as u64 + d.len() as u64;
        assert!(self.allowed.iter().any(|&(s, t)| a >= s && e <= t as u64), "program {a:#x}+{} outside allowed windows", d.len());
        self.sim.program(a, d)
    }
    fn erase(&mut self, a: u32, l: u32) -> nor_core::Result<()> {
        self.writes += 1;
        let e = a as u64 + l as u64;
        assert!(self.allowed.iter().any(|&(s, t)| a >= s && e <= t as u64), "erase {a:#x}+{l:#x} outside allowed windows");
        self.sim.erase(a, l)
    }
}

#[test]
fn fuzz_ota_on_corrupt_otadata() {
    let mut r = Rng::new(0x07A);
    let table = good_table();
    let l = Layout::from_table(&table, true).unwrap();
    let mut boots = 0u64;
    let n = 12_000u64;
    for i in 0..n {
        let mut sim = SimNor::new(SimConfig::small(1 << 20, 4096, 256));
        // random otadata sectors: noise, valid records with random seq/state, torn variants
        for s in 0..2u32 {
            let off = 0xF000 + s * 0x1000;
            let rec = match r.below(5) {
                0 => None,
                1 => {
                    let mut b = [0u8; 32];
                    r.fill(&mut b);
                    Some(b)
                }
                _ => {
                    let rs = r.next() as u32;
                    let seq = [1u32, 2, 3, 4, 5, 0, u32::MAX, u32::MAX - 1, rs][r.below(9) as usize];
                    let rt = r.next() as u32;
                    let st = [0, 1, 2, 3, 4, u32::MAX, rt][r.below(7) as usize];
                    let mut b = Record { seq, state: st }.encode();
                    if r.below(4) == 0 {
                        b[r.below(32) as usize] ^= 1 << r.below(8);
                    }
                    Some(b)
                }
            };
            if let Some(b) = rec {
                let _ = sim.program(off, &b);
            }
        }
        // random images in slots: valid-looking or noise
        let mut valid_slots = [false; 3];
        for (k, off) in [0x20000u32, 0x60000, 0xA0000].into_iter().enumerate() {
            if r.below(3) != 0 {
                let _ = sim.program(off, b"OKIMG");
                valid_slots[k] = true;
            }
        }
        let before = sim.mem().to_vec();
        let mut w = Window { sim, allowed: vec![(0xF000, 0x11000)], writes: 0 };
        let asked = std::cell::RefCell::new(Vec::new());
        let mut v = |s: &SlotInfo, img: &mut dyn NorFlash| {
            asked.borrow_mut().push(s.kind);
            let mut b = [0u8; 5];
            img.read(0, &mut b).map_err(VerifyError::Io)?;
            // write attempts through the verifier's view are refused
            assert_eq!(img.program(0, &[0]), Err(Error::WriteProtected));
            assert_eq!(img.erase(0, 4096), Err(Error::WriteProtected));
            if &b == b"OKIMG" { Ok(()) } else { Err(VerifyError::Rejected) }
        };
        for _ in 0..3 {
            match select_boot(&mut w, &l, &mut v) {
                Ok(b) => {
                    boots += 1;
                    // the verifier approved exactly this slot
                    let idx = match b.slot().kind {
                        SlotKind::Factory => 0,
                        SlotKind::Ota(k) => 1 + k as usize,
                    };
                    assert!(valid_slots[idx], "iter {i}: booted a slot that does not verify");
                    assert!(asked.borrow().contains(&b.slot().kind));
                }
                Err(e) => assert!(matches!(e, Error::NoBootable | Error::Verify | Error::Corrupt), "{e:?}"),
            }
        }
        // nothing outside otadata changed
        let after = w.sim.mem();
        assert_eq!(&before[..0xF000], &after[..0xF000]);
        assert_eq!(&before[0x11000..], &after[0x11000..]);
        let _ = (read_records(&mut w, &l), otadata_blank(&mut w, &l));
        // set_boot cannot be reached without a VerifiedSlot; try it through verify_slot on random state
        let mut deny = |_: &SlotInfo, _: &mut dyn NorFlash| Err(VerifyError::Rejected);
        assert!(verify_slot(&mut w, &l, 0, &mut deny).is_err());
        assert_eq!(select_boot(&mut w, &l, &mut deny).err(), Some(Error::NoBootable));
    }
    println!("ota fuzz: {n} random otadata images, {boots} successful boots");
    assert!(boots > 1000);
    count(n);
}

// ---- nor-log / fs on corrupt images -------------------------------------------------------------------------------------

#[test]
fn fuzz_log_and_fs_on_corrupt_images() {
    let mut r = Rng::new(0x106);
    let cfg = FsConfig { store: Config { base: 1024, sectors: 6, max_key: 16, max_value: 48 }, chunk: 32 };
    // a populated image to corrupt
    let mut base_sim = SimNor::new(SimConfig::small(8192, 512, 64));
    {
        let mut fs = Fs::mount(&mut base_sim, cfg).unwrap();
        for i in 0..30u8 {
            fs.write(format!("f{}", i % 5).as_bytes(), &vec![i; (i as usize * 7) % 120]).unwrap();
        }
    }
    let n = 6000u64;
    let (mut mounted, mut failed) = (0u64, 0u64);
    for round in 0..n {
        let mut sim = base_sim.clone();
        let mem = sim.mem_mut();
        match round % 4 {
            0 => {
                for _ in 0..1 + r.below(6) {
                    let a = 1024 + r.below(3072) as usize;
                    mem[a] ^= 1 << r.below(8);
                }
            }
            1 => {
                for _ in 0..1 + r.below(20) {
                    let a = 1024 + r.below(3072) as usize;
                    mem[a] = r.byte();
                }
            }
            2 => {
                let s = 1024 + r.below(3072) as usize;
                let l = r.below(600) as usize;
                for b in mem[s..(s + l).min(4096)].iter_mut() {
                    *b = if r.below(2) == 0 { 0xFF } else { r.byte() };
                }
            }
            _ => {
                for b in mem[1024..4096].iter_mut() {
                    *b = if r.below(8) == 0 { r.byte() } else { 0xFF };
                }
            }
        }
        let outside_before = (mem[..1024].to_vec(), mem[4096..].to_vec());
        let w = Window { sim, allowed: vec![(1024, 4096)], writes: 0 };
        let mut w = w;
        match Fs::mount(&mut w, cfg) {
            Err(_) => failed += 1,
            Ok(mut fs) => {
                mounted += 1;
                let mut names = Vec::new();
                let _ = fs.list(|n| names.push(n.to_vec()));
                let mut buf = [0u8; 300];
                for nm in names.iter().chain([b"f1".to_vec(), b"zz".to_vec()].iter()) {
                    let _ = fs.size(nm);
                    let _ = fs.read(nm, r.below(200) as u32, &mut buf);
                }
                let _ = fs.write(b"new", &[7u8; 90]);
                let _ = fs.write(b"f2", &[9u8; 40]);
                let _ = fs.remove(b"f3");
                let _ = fs.cleanup();
                let _ = fs.store().audit();
            }
        }
        assert_eq!(&w.sim.mem()[..1024], &outside_before.0[..], "round {round}: wrote below the store");
        assert_eq!(&w.sim.mem()[4096..], &outside_before.1[..], "round {round}: wrote above the store");
    }
    println!("log/fs fuzz: {n} corrupt images, {mounted} mounted, {failed} refused");
    assert!(mounted > 1000);
    count(n);
}

#[test]
fn zz_total() {
    println!("fuzz iterations counted in this process: {}", ITER.load(Ordering::Relaxed));
}
