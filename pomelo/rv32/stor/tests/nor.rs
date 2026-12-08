// SPDX-License-Identifier: GPL-2.0-only
//! NOR integration: SpiNor<SimNor> (real command-level driver on a RAM chip with true NOR semantics) -> partition table ->
//! NorBlk / PFS / nor-log / OTA, with power cuts at random points and wear counters.
use nor_core::{Error, NorFlash, Region, crc::crc32_le};
use nor_part::ota::{SlotInfo, SlotKind, VerifyError};
use nor_part::table::{Entry, SUB_APP_OTA_MIN, SUB_DATA_OTA, Table, TYPE_APP, TYPE_DATA};
use nor_sim::{Faults, Rng, SimConfig, SimNor, Torn};
use pomelo_stor::blk::{BlkError, BlockDev, Cached, Policy};
use pomelo_stor::nor_blk::{NorSystem, SharedNor};
use pomelo_stor::pfs::{Config, Pfs};
use spi_nor::{Options, SpiNor};

const MB: u32 = 1 << 20;

fn table() -> Table {
    let mut t = Table::new();
    t.push(Entry::new("otadata", TYPE_DATA, SUB_DATA_OTA, 0xd000, 0x2000, 0)).unwrap();
    t.push(Entry::new("ota_0", TYPE_APP, SUB_APP_OTA_MIN, 0x10000, 0x20000, 0)).unwrap();
    t.push(Entry::new("ota_1", TYPE_APP, SUB_APP_OTA_MIN + 1, 0x30000, 0x20000, 0)).unwrap();
    t.push(Entry::new("pomelo", TYPE_DATA, 0x40, 0x50000, 0x40000, 0)).unwrap();
    t.push(Entry::new("nvs", TYPE_DATA, 2, 0x90000, 0x10000, 0)).unwrap();
    t
}

fn chip() -> SimNor {
    let mut s = SimNor::new(SimConfig::w25q(MB));
    let t = table();
    // write the table through the raw simulator interface (what the flashing tool does)
    let mut raw = [0u8; nor_part::table::TABLE_LEN];
    t.to_bytes(&mut raw);
    s.erase(0x8000, 0x1000).unwrap();
    s.program(0x8000, &raw).unwrap();
    s
}

fn spi(sim: SimNor) -> SpiNor<SimNor> {
    SpiNor::probe(sim, Options::default()).expect("probe")
}

/// image = len u32 | payload | crc32(len||payload)
fn image(tag: u8, len: usize) -> Vec<u8> {
    let mut v = (len as u32).to_le_bytes().to_vec();
    v.extend((0..len).map(|i| (i as u8).wrapping_mul(tag).wrapping_add(tag)));
    let c = crc32_le(0, &v);
    v.extend(c.to_le_bytes());
    v
}
fn verify(slot: &SlotInfo, img: &mut dyn NorFlash) -> Result<(), VerifyError> {
    let mut h = [0u8; 4];
    img.read(0, &mut h).map_err(VerifyError::Io)?;
    let len = u32::from_le_bytes(h) as usize;
    if len == 0 || len + 8 > slot.size as usize {
        return Err(VerifyError::Rejected);
    }
    let mut v = vec![0u8; len + 8];
    img.read(0, &mut v).map_err(VerifyError::Io)?;
    let c = u32::from_le_bytes(v[len + 4..].try_into().unwrap());
    if c == crc32_le(0, &v[..len + 4]) { Ok(()) } else { Err(VerifyError::Rejected) }
}
fn slot_image(sys: &NorSystem<SpiNor<SimNor>>, idx: u8) -> Option<Vec<u8>> {
    let mut r = sys.region(&format!("ota_{idx}"), false).unwrap();
    let mut h = [0u8; 4];
    r.read(0, &mut h).unwrap();
    let len = u32::from_le_bytes(h) as usize;
    if len > 0x1F000 {
        return None;
    }
    let mut v = vec![0u8; len + 8];
    r.read(0, &mut v).unwrap();
    Some(v)
}

#[test]
fn table_partitions_and_raw_block_devices() {
    let sys = NorSystem::open(spi(chip()), false).expect("table");
    assert_eq!(sys.table.len(), 5);
    assert!(sys.layout.is_some());
    // partition windows are bounded: the pomelo partition cannot touch its neighbours
    let mut d = sys.block_dev("pomelo", true).unwrap();
    let i = d.info();
    assert_eq!((i.sector_size, i.sectors, i.write_protected), (4096, 64, false));
    assert_eq!(d.write(64, &[0u8; 4096]), Err(BlkError::OutOfRange));
    assert_eq!(d.read(63, &mut [0u8; 8192]), Err(BlkError::OutOfRange));
    let mut a = vec![0xA5u8; 4096];
    a[7] = 1;
    d.write(0, &a).unwrap();
    d.write(63, &a).unwrap();
    let mut r = vec![0u8; 4096];
    d.read(63, &mut r).unwrap();
    assert_eq!(r, a);
    // rewriting needs erase when a 0 would have to go back to 1; same data = no wear
    let e0 = d.erases;
    d.write(0, &a).unwrap();
    assert_eq!(d.erases, e0, "identical data: no erase");
    let b = vec![0xFFu8; 4096];
    d.write(0, &b).unwrap();
    assert_eq!(d.erases, e0 + 1, "setting bits back needs an erase");
    let b2 = vec![0x0Fu8; 4096];
    d.write(0, &b2).unwrap(); // from erased: program only
    assert_eq!(d.erases, e0 + 1);
    // neighbours (ota_1 sits at 0x30000, nvs at 0x90000) untouched
    let mut raw = vec![0u8; 4096];
    sys.region("ota_1", false).unwrap().read(0, &mut raw).unwrap();
    assert!(raw.iter().all(|&x| x == 0xFF));
    // read-only partition devices refuse writes
    let mut ro = sys.block_dev("ota_0", false).unwrap();
    assert!(ro.info().write_protected);
    assert_eq!(ro.write(0, &a), Err(BlkError::WriteProtected));
    assert_eq!(ro.erase(0, 1), Err(BlkError::WriteProtected));
    assert!(sys.block_dev("nope", false).is_err());
    // the cache layers on top
    let mut c = Cached::new(d, 4, Policy::WriteThrough);
    c.read(0, &mut r).unwrap();
    assert_eq!(r, b2);
}

#[test]
fn wear_counters_match_the_chip() {
    let sys = NorSystem::open(spi(chip()), false).unwrap();
    let mut d = sys.block_dev("pomelo", true).unwrap();
    let mut rng = Rng::new(3);
    let mut buf = vec![0u8; 4096];
    for i in 0..300u32 {
        rng.fill(&mut buf);
        d.write((i % 5) as u64, &buf).unwrap(); // random data: (nearly) always needs an erase
    }
    let w = d.wear().unwrap();
    assert_eq!(w.units, 64);
    assert_eq!(w.total_erases, d.erases);
    assert_eq!(w.max_erases, 59, "60 writes per sector, the first one lands on blank flash");
    assert_eq!(w.min_erases, 0);
    // the chip's own counters agree (partition starts at 0x50000 = unit 80)
    let chip_counts: Vec<u32> = sys.flash.with(|f| f.bus().erase_counts()[80..144].to_vec());
    for s in 0..64 {
        assert_eq!(chip_counts[s], d.erase_count(s as u64), "unit {s}");
    }
}

#[test]
fn pfs_kv_and_ota_share_one_flash() {
    let sys = NorSystem::open(spi(chip()), false).unwrap();
    // PFS in the "pomelo" partition (0x40000 = 64 sectors)
    let region = sys.region("pomelo", true).unwrap();
    let cfg = Config { base: 0, sectors: 64, max_files: 32, max_extents: 4096, page: 512 };
    let mut fs = Pfs::mount(region, cfg).expect("blank partition mounts");
    // nor-log in "nvs"
    let nv = sys.region("nvs", true).unwrap();
    let mut kv = nor_log::Store::mount(nv, nor_log::Config { base: 0, sectors: 16, max_key: 16, max_value: 64 }).unwrap();
    let mut ota = sys.ota(SlotKind::Ota(0)).unwrap();
    // interleave all three on the one chip
    let f = fs.create(b"config", 0, 0, 0o600).unwrap();
    fs.write(f, 0, b"hostname=pomelo\n").unwrap();
    kv.put(b"boots", &1u32.to_le_bytes()).unwrap();
    let img = image(5, 9000);
    assert_eq!(ota.begin(img.len() as u32).unwrap(), 1, "update goes to the slot that is not running");
    for c in img.chunks(1000) {
        ota.write(c).unwrap();
        kv.put(b"boots", &2u32.to_le_bytes()).unwrap();
        fs.write(f, 16, b"x").ok();
    }
    assert_eq!(ota.finish(&mut verify).unwrap(), 1);
    let mut b = [0u8; 4];
    assert_eq!(kv.get(b"boots", &mut b).unwrap(), Some(4));
    let boot = ota.select_boot(&mut verify).unwrap();
    assert_eq!(boot.slot().kind, SlotKind::Ota(1));
    assert_eq!(slot_image(&sys, 1).unwrap(), img);
    let mut buf = vec![0u8; 16];
    assert_eq!(fs.read(f, 0, &mut buf).unwrap(), 17.min(buf.len()));
    // the running slot cannot be overwritten, even by mistake
    let mut ota_b = sys.ota(SlotKind::Ota(1)).unwrap();
    assert_eq!(ota_b.begin(100).unwrap(), 0);
    ota_b.abort();
    assert!(sys.ota(SlotKind::Ota(1)).unwrap().layout.slot(1).is_some());
    // too large
    assert_eq!(ota.begin(0x20001), Err(Error::OutOfBounds));
}

/// Power cut at (almost) every step of a complete OTA update: boot selection afterwards is always a complete, verified image,
/// and it is either the old one or the new one.
#[test]
fn ota_power_cut_always_leaves_a_bootable_slot() {
    let v1 = image(3, 20_000);
    let v2 = image(9, 30_000);
    // reference: install v1 into slot 0, then update to slot 1 with v2; count steps of the update
    let base = {
        let sys = NorSystem::open(spi(chip()), false).unwrap();
        let mut ota = sys.ota(SlotKind::Factory).unwrap();
        assert_eq!(ota.begin(v1.len() as u32).unwrap(), 0);
        for c in v1.chunks(777) {
            ota.write(c).unwrap();
        }
        ota.finish(&mut verify).unwrap();
        drop(ota);
        let mut s = sys.flash.clone();
        drop(sys);
        assert_eq!(s.strong_count(), 1);
        let bus = s.with(|f| std::mem::replace(f.bus(), SimNor::new(SimConfig::w25q(4096 * 2))));
        bus
    };
    let steps0 = base.steps_done();
    let update = |sim: SimNor| -> (SimNor, bool) {
        let mut sim = sim;
        sim.faults.log_erase_steps = false;
        let sys = match NorSystem::open(SpiNor::probe(sim, Options::default()).unwrap(), false) {
            Ok(s) => s,
            Err(_) => unreachable!(),
        };
        let mut ota = sys.ota(SlotKind::Ota(0)).unwrap();
        let r = (|| -> Result<(), Error> {
            ota.begin(v2.len() as u32)?;
            for c in v2.chunks(900) {
                ota.write(c)?;
            }
            ota.finish(&mut verify)?;
            Ok(())
        })();
        let ok = r.is_ok();
        let flash = sys.flash.clone();
        drop(ota);
        drop(sys);
        let mut spi = flash.with(|f| std::mem::replace(f.bus(), SimNor::new(SimConfig::w25q(4096 * 2))));
        let _ = &mut spi;
        (spi, ok)
    };
    // full run for the step count
    let (done, ok) = update(base.clone());
    assert!(ok);
    let total = done.steps_done() - steps0;
    assert!(total > 30_000, "total steps {total}");
    {
        // control: without a cut the new image boots
        let sys = NorSystem::open(SpiNor::probe(done.clone(), Options::default()).unwrap(), false).unwrap();
        let boot = sys.ota(SlotKind::Ota(0)).unwrap().select_boot(&mut verify).unwrap();
        assert_eq!(boot.slot().kind, SlotKind::Ota(1));
        assert_eq!(slot_image(&sys, 1).unwrap(), v2);
    }
    let mut pick = Rng::new(99);
    let (mut old_boots, mut new_boots) = (0, 0);
    let cuts = 400 + 120;
    for k in 0..cuts {
        let mut sim = base.clone();
        sim.faults = Faults { cut_at: Some(steps0 + 1 + if k >= 400 { total - 1 - (k - 400) } else if k % 4 == 0 { total - 1 - pick.below(400) } else { pick.below(total) }), torn: if k % 2 == 0 { Torn::Random } else { Torn::Clean }, seed: k, ..Faults::default() };
        let (mut sim, ok) = update(sim);
        let _ = ok;
        sim.power_on();
        // "reboot": reopen, select the boot slot with the verifier
        let sys = NorSystem::open(SpiNor::probe(sim, Options::default()).unwrap(), false).unwrap();
        let ota = sys.ota(SlotKind::Ota(0)).unwrap();
        let boot = ota.select_boot(&mut verify).expect("always something bootable");
        let idx = match boot.slot().kind { SlotKind::Ota(i) => i, SlotKind::Factory => panic!("no factory here") };
        let got = slot_image(&sys, idx).unwrap();
        if idx == 0 {
            assert_eq!(got, v1, "cut {k}: old slot must be intact");
            old_boots += 1;
        } else {
            assert_eq!(got, v2, "cut {k}: new slot must be complete");
            new_boots += 1;
        }
        // slot 0 (the running image) is never touched by the update
        assert_eq!(slot_image(&sys, 0).unwrap(), v1);
    }
    eprintln!("ota: {cuts} cuts over {total} steps: {old_boots} booted the old image, {new_boots} the new one, 0 inconsistent");
    assert!(old_boots > 0);
}

#[test]
fn pfs_on_the_real_driver_stack_survives_power_cuts() {
    let cfg = Config { base: 0, sectors: 64, max_files: 8, max_extents: 512, page: 256 };
    let mut start = chip();
    start.faults.torn = Torn::Random;
    // reference run on the stack to count steps
    let run = |sim: SimNor, n: u32| -> (SimNor, Vec<Vec<u8>>, usize) {
        let sys = NorSystem::open(SpiNor::probe(sim, Options::default()).unwrap(), false).unwrap();
        let mut fs = Pfs::mount(sys.region("pomelo", true).unwrap(), cfg).unwrap();
        let mut states = vec![];
        let mut done = 0;
        let mut content: Vec<u8> = vec![];
        let id = match fs.lookup(b"log") { Some(f) => f.id, None => match fs.create(b"log", 0, 0, 0o644) { Ok(i) => i, Err(_) => return (take(sys, fs), states, 0) } };
        for i in 0..n {
            let chunk = vec![i as u8; 100 + (i as usize % 150)];
            states.push(content.clone());
            match fs.write(id, content.len() as u32, &chunk) {
                Ok(k) if k == chunk.len() => { content.extend_from_slice(&chunk); done += 1 }
                _ => break,
            }
        }
        states.push(content);
        (take(sys, fs), states, done)
    };
    fn take(sys: NorSystem<SpiNor<SimNor>>, fs: Pfs<Region<SharedNor<SpiNor<SimNor>>>>) -> SimNor {
        drop(fs);
        let f = sys.flash.clone();
        drop(sys);
        f.with(|x| std::mem::replace(x.bus(), SimNor::new(SimConfig::w25q(4096 * 2))))
    }
    let (full, states, done) = run(start.clone(), 400);
    assert_eq!(done, 400);
    let total = full.steps_done() - start.steps_done();
    let mut pick = Rng::new(5);
    for k in 0..200u64 {
        let mut sim = start.clone();
        sim.faults.cut_at = Some(sim.steps_done() + 1 + pick.below(total));
        sim.faults.seed = k;
        let (mut sim, _, done) = run(sim, 400);
        sim.power_on();
        let sys = NorSystem::open(SpiNor::probe(sim, Options::default()).unwrap(), false).unwrap();
        let mut fs = Pfs::mount(sys.region("pomelo", true).unwrap(), cfg).expect("remount");
        let fi = fs.lookup(b"log");
        let mut got = vec![];
        if let Some(fi) = fi {
            got = vec![0u8; fi.size as usize];
            let mut o = 0;
            while o < got.len() { o += fs.read(fi.id, o as u32, &mut got[o..]).unwrap(); }
        }
        // `done` completed appends (+ possibly the one in flight): the file is exactly one of two prefixes
        assert!(got == states[done] || (done + 1 < states.len() && got == states[done + 1]) || (done + 1 == states.len() && got == states[done]), "cut {k}: file has {} bytes, expected states[{done}] ({}) or the next", got.len(), states[done].len());
        assert_eq!(fs.audit().unwrap().1, 0);
    }
}
