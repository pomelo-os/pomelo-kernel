// SPDX-License-Identifier: GPL-2.0-only
//! SD block layer against the mock cards: SD-bus mode (MockSd) and SPI mode (SpiSdHost over MockSpiCard), with faults.
use nor_core::NorFlash;
use pomelo_stor::blk::{BlkError, BlockDev, Cached, Policy, RamDisk, Registry};
use pomelo_stor::mock::{MockSd, MockSpiCard};
use pomelo_stor::nor_blk::BlkNor;
use pomelo_stor::pfs::{Config, Pfs};
use pomelo_stor::sd::{SdBlk, SpiSdHost};

fn pat(sector: u64, len: usize) -> Vec<u8> {
    (0..len).map(|i| (sector as usize * 31 + i * 7) as u8).collect()
}

fn exercise<D: BlockDev>(d: &mut D, sectors: u64) {
    assert_eq!(d.info().sectors, sectors);
    // single + multi block write / read
    let w = pat(3, 512);
    d.write(3, &w).unwrap();
    let mut r = vec![0u8; 512];
    d.read(3, &mut r).unwrap();
    assert_eq!(r, w);
    let w = pat(10, 512 * 6);
    d.write(10, &w).unwrap();
    let mut r = vec![0u8; 512 * 6];
    d.read(10, &mut r).unwrap();
    assert_eq!(r, w);
    // last sector, bounds
    d.write(sectors - 1, &pat(9, 512)).unwrap();
    assert_eq!(d.write(sectors, &pat(9, 512)), Err(BlkError::OutOfRange));
    assert_eq!(d.read(sectors - 1, &mut vec![0u8; 1024]), Err(BlkError::OutOfRange));
    assert_eq!(d.read(0, &mut vec![0u8; 100]), Err(BlkError::Unaligned));
    assert_eq!(d.read(u64::MAX, &mut vec![0u8; 512]), Err(BlkError::OutOfRange));
}

#[test]
fn sd_bus_mode_sdsc_and_sdhc() {
    for card in [MockSd::sdsc(64 * 1024), MockSd::sdhc(0)] {
        let sectors = card.sectors();
        let hc = sectors == 1024;
        let mut d = SdBlk::init(card).unwrap();
        assert_eq!(d.card.high_capacity, hc);
        assert_eq!(d.card.sectors, sectors);
        exercise(&mut d, sectors);
        assert_eq!(d.counters.retries, 0);
    }
}

#[test]
fn sd_bus_write_protect() {
    let mut c = MockSd::sdsc(64 * 1024);
    c.wp = true;
    let mut d = SdBlk::init(c).unwrap();
    assert!(d.info().write_protected);
    assert_eq!(d.write(0, &[0u8; 512]), Err(BlkError::WriteProtected));
    d.host().wp = false;
    assert!(d.write(0, &[1u8; 512]).is_ok());
}

#[test]
fn sd_bus_crc_errors_are_retried_then_reported() {
    let mut d = SdBlk::init(MockSd::sdsc(64 * 1024)).unwrap();
    d.write(5, &pat(5, 512)).unwrap();
    // two CRC errors then success: invisible to the caller, visible in the counters
    d.host().faults.read_crc_next = 2;
    let mut r = vec![0u8; 512];
    d.read(5, &mut r).unwrap();
    assert_eq!(r, pat(5, 512));
    assert_eq!((d.counters.crc, d.counters.retries, d.counters.recovered, d.counters.failed), (2, 2, 1, 0));
    // multi-block read hit by one error: stop command, then single-block retries
    d.write(20, &pat(20, 512 * 4)).unwrap();
    d.host().faults.read_crc_next = 2;
    let mut r = vec![0u8; 512 * 4];
    d.read(20, &mut r).unwrap();
    assert_eq!(r, pat(20, 512 * 4));
    assert!(d.host().stats.stops >= 1);
    // persistent failure: bounded
    d.host().faults.read_crc_next = 1000;
    assert_eq!(d.read(5, &mut vec![0u8; 512]), Err(BlkError::Crc));
    assert_eq!(d.counters.failed, 1);
    d.host().faults.read_crc_next = 0;
    // write CRC errors
    d.host().faults.write_crc_next = 2;
    d.write(6, &pat(6, 512)).unwrap();
    d.host().faults.write_crc_next = 100;
    assert_eq!(d.write(6, &pat(7, 512)), Err(BlkError::Crc));
    d.host().faults.write_crc_next = 0;
    // a permanently bad sector fails, its neighbours do not
    d.host().faults.bad_sector = Some(9);
    assert!(d.read(9, &mut vec![0u8; 512]).is_err());
    assert!(d.read(8, &mut vec![0u8; 512]).is_ok());
    assert!(d.write(9, &pat(1, 512)).is_err());
    d.host().faults.bad_sector = None;
}

#[test]
fn sd_bus_timeouts_and_stuck_busy() {
    let mut d = SdBlk::init(MockSd::sdsc(64 * 1024)).unwrap();
    d.host().faults.cmd_timeouts = 2;
    let mut r = vec![0u8; 512];
    d.read(1, &mut r).unwrap();
    assert!(d.counters.timeouts >= 1 && d.counters.recovered >= 1);
    d.host().faults.cmd_timeouts = 1_000;
    assert_eq!(d.read(1, &mut r), Err(BlkError::Timeout));
    d.host().faults.cmd_timeouts = 0;
    // busy for a few polls: the write waits (bounded) and succeeds
    d.host().faults.busy_polls = 5;
    d.write(2, &pat(2, 512)).unwrap();
    // busy forever: bounded wait, then an error, not a hang
    d.host().faults.stuck_busy = true;
    assert_eq!(d.write(2, &pat(3, 512)), Err(BlkError::Timeout));
    d.host().faults.stuck_busy = false;
    // no card
    let mut c = MockSd::sdsc(64 * 1024);
    c.faults.never_ready = true;
    assert!(SdBlk::init(c).is_err());
    let mut c = MockSd::sdsc(64 * 1024);
    c.faults.cmd_timeouts = 10_000;
    assert!(SdBlk::init(c).is_err());
}

fn spi_dev(card: MockSpiCard) -> SdBlk<SpiSdHost<MockSpiCard>> {
    SdBlk::init(SpiSdHost::new(card)).expect("SPI-mode init through sd_proto")
}

#[test]
fn spi_mode_init_and_io() {
    for card in [MockSpiCard::sdsc(64 * 1024), MockSpiCard::sdhc(0)] {
        let sectors = (card.data.len() / 512) as u64;
        let hc = sectors == 1024;
        let mut d = spi_dev(card);
        assert_eq!(d.card.high_capacity, hc);
        assert_eq!(d.card.sectors, sectors);
        assert_eq!(d.card.bus_width, 1);
        exercise(&mut d, sectors);
        assert_eq!(d.counters.retries, 0);
        assert_eq!(d.host().crc_errors, 0);
        // the host really used CRC-checked SPI framing: CMD59 sent
        assert!(d.host().spi().cmds.contains(&59));
    }
}

#[test]
fn spi_mode_faults_crc_timeout_busy() {
    let mut d = spi_dev(MockSpiCard::sdsc(64 * 1024));
    d.write(4, &pat(4, 512)).unwrap();
    // data CRC errors on read are detected (CRC16) and retried
    d.host().spi().faults.bad_crc_blocks = 2;
    let mut r = vec![0u8; 512];
    d.read(4, &mut r).unwrap();
    assert_eq!(r, pat(4, 512));
    assert_eq!(d.host().crc_errors, 2);
    assert_eq!(d.counters.recovered, 1);
    // multi-block read with a bad block
    d.write(30, &pat(30, 512 * 3)).unwrap();
    d.host().spi().faults.bad_crc_blocks = 1;
    let mut r = vec![0u8; 512 * 3];
    d.read(30, &mut r).unwrap();
    assert_eq!(r, pat(30, 512 * 3));
    // card refuses a written block (CRC token), retry succeeds
    d.host().spi().faults.reject_writes_crc = 1;
    d.write(7, &pat(7, 512)).unwrap();
    d.read(7, &mut r[..512]).unwrap();
    assert_eq!(&r[..512], &pat(7, 512)[..]);
    // dropped commands (no response): timeouts, bounded
    d.host().spi().faults.drop_cmds = 2;
    d.read(4, &mut r[..512]).unwrap();
    assert!(d.host().timeouts >= 1);
    d.host().spi().faults.drop_cmds = 100_000;
    assert_eq!(d.read(4, &mut r[..512]), Err(BlkError::Timeout));
    d.host().spi().faults.drop_cmds = 0;
    // stuck busy after write: bounded
    d.host().spi().faults.stuck_busy = true;
    assert_eq!(d.write(8, &pat(8, 512)), Err(BlkError::Timeout));
    d.host().spi().faults.stuck_busy = false;
    // write error token
    d.host().spi().faults.bad_sector = Some(11);
    assert!(d.write(11, &pat(11, 512)).is_err());
    d.host().spi().faults.bad_sector = None;
    // persistent CRC failure gives up
    d.host().spi().faults.bad_crc_blocks = 1000;
    assert_eq!(d.read(4, &mut r[..512]), Err(BlkError::Crc));
    d.host().spi().faults.bad_crc_blocks = 0;
    assert!(d.read(4, &mut r[..512]).is_ok());
}

#[test]
fn spi_mode_no_card_and_wp() {
    let mut c = MockSpiCard::sdsc(64 * 1024);
    c.faults.drop_cmds = 1_000_000;
    assert!(SdBlk::init(SpiSdHost::new(c)).is_err());
    let mut c = MockSpiCard::sdsc(64 * 1024);
    c.faults.never_ready = true;
    assert!(SdBlk::init(SpiSdHost::new(c)).is_err());
    let mut c = MockSpiCard::sdsc(64 * 1024);
    c.wp = true;
    let mut d = SdBlk::init(SpiSdHost::new(c)).unwrap();
    assert_eq!(d.write(0, &[0u8; 512]), Err(BlkError::WriteProtected));
}

#[test]
fn cache_lru_bounds_and_policies() {
    let mut rd = RamDisk::new(64, 512);
    for s in 0..64u64 {
        rd.write(s, &pat(s, 512)).unwrap();
    }
    let mut c = Cached::new(rd, 4, Policy::WriteThrough);
    let mut b = vec![0u8; 512];
    for s in 0..4 {
        c.read(s, &mut b).unwrap();
    }
    assert_eq!((c.stats.misses, c.stats.hits, c.resident()), (4, 0, 4));
    c.read(0, &mut b).unwrap(); // hit, makes 0 the most recent
    c.read(10, &mut b).unwrap(); // evicts the LRU = sector 1
    assert_eq!(c.resident(), 4, "bounded");
    let h = c.stats.hits;
    c.read(0, &mut b).unwrap();
    assert_eq!(c.stats.hits, h + 1, "0 survived");
    let m = c.stats.misses;
    c.read(1, &mut b).unwrap();
    assert_eq!(c.stats.misses, m + 1, "1 was evicted");
    for s in 0..64u64 {
        c.read(s, &mut b).unwrap();
        assert_eq!(b, pat(s, 512));
        assert!(c.resident() <= 4);
    }
    // a request larger than the cache bypasses it
    let mut big = vec![0u8; 512 * 16];
    c.read(0, &mut big).unwrap();
    assert!(c.stats.bypass >= 1 && c.resident() <= 4);
    // write-through: the device has it immediately
    c.write(5, &pat(99, 512)).unwrap();
    assert_eq!(&c.inner().bytes()[5 * 512..6 * 512], &pat(99, 512)[..]);
    // write-back: the device does not until flush / eviction
    let rd = c.into_inner();
    let mut c = Cached::new(rd, 2, Policy::WriteBack);
    c.write(6, &pat(77, 512)).unwrap();
    assert_eq!(&c.inner().bytes()[6 * 512..7 * 512], &pat(6, 512)[..], "not yet on the device");
    assert_eq!(c.dirty(), 1);
    c.write(7, &pat(78, 512)).unwrap();
    c.write(8, &pat(79, 512)).unwrap(); // evicts 6 -> written back
    assert_eq!(&c.inner().bytes()[6 * 512..7 * 512], &pat(77, 512)[..]);
    c.read(6, &mut b).unwrap();
    assert_eq!(b, pat(77, 512));
    c.flush().unwrap();
    assert_eq!(c.dirty(), 0);
    assert_eq!(&c.inner().bytes()[8 * 512..9 * 512], &pat(79, 512)[..]);
    // write protect is enforced before anything is cached
    c.inner().set_wp(true);
    assert_eq!(c.write(1, &pat(1, 512)), Err(BlkError::WriteProtected));
}

#[test]
fn registry_holds_four() {
    let mut r = Registry::new();
    for i in 0..4 {
        let n = format!("blk{i}");
        assert_eq!(r.register(&n, Box::new(RamDisk::new(8, 512))), Ok(i));
    }
    assert_eq!(r.register("blk4", Box::new(RamDisk::new(8, 512))), Err(BlkError::Full));
    assert_eq!(r.register("blk0", Box::new(RamDisk::new(8, 512))), Err(BlkError::Unsupported), "duplicate name");
    assert_eq!(r.find("blk2"), Some(2));
    r.write(2, 1, &[5u8; 512]).unwrap();
    let mut b = [0u8; 512];
    r.read(2, 1, &mut b).unwrap();
    assert_eq!(b, [5u8; 512]);
    assert_eq!(r.stats(2).unwrap().writes, 1);
    assert_eq!(r.read(3, 100, &mut b), Err(BlkError::OutOfRange));
    assert_eq!(r.stats(3).unwrap().errors, 1);
    assert!(r.unregister(1).is_some());
    assert_eq!(r.read(1, 0, &mut b), Err(BlkError::NoMedia));
    assert_eq!(r.register("new", Box::new(RamDisk::new(8, 512))), Ok(1));
}

#[test]
fn pfs_on_sd_survives_torn_sector_writes() {
    use std::collections::BTreeMap;
    let cfgp = Config { base: 0, sectors: 16, max_files: 16, max_extents: 1024, page: 128 };
    let mut cuts = 0;
    for (variant, cut_after) in (0..).zip([5u32, 17, 40, 77, 130, 200, 333, 500, 801, 1200]) {
        let mut card = MockSd::sdsc(64 * 1024);
        let mut blk = SdBlk::init(card).unwrap();
        let _ = &mut blk;
        let mut nor = BlkNor::new(blk, 4096).unwrap();
        assert_eq!(Pfs::mount(BlkNor::new(SdBlk::init(MockSd::sdsc(64 * 1024)).unwrap(), 4096).unwrap(), cfgp).err(), Some(nor_core::Error::NotFound), "unformatted card is refused");
        Pfs::format(&mut nor, cfgp).unwrap();
        nor.dev().host().faults.power_cut_after_writes = Some(cut_after);
        let mut fs = Pfs::mount(nor, cfgp).unwrap();
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut inflight: Option<BTreeMap<Vec<u8>, Vec<u8>>> = None;
        let mut i = 0u32;
        'run: loop {
            i += 1;
            if i > 4000 {
                break;
            }
            let name = format!("f{}", i % 5).into_bytes();
            let mut next = model.clone();
            let r = if !model.contains_key(&name) {
                next.insert(name.clone(), vec![]);
                fs.create(&name, 0, 0, 0o644).map(|_| ())
            } else if i % 7 == 0 {
                next.remove(&name);
                fs.unlink(&name)
            } else {
                let chunk = pat(i as u64, 100);
                next.get_mut(&name).unwrap().extend_from_slice(&chunk);
                let id = fs.lookup(&name).unwrap().id;
                let sz = fs.lookup(&name).unwrap().size;
                match fs.write(id, sz, &chunk) {
                    Ok(100) => Ok(()),
                    Ok(_) => { next = model.clone(); continue 'run }
                    Err(e) => Err(e),
                }
            };
            match r {
                Ok(()) => model = next,
                Err(nor_core::Error::NoSpace) => { model = next; }
                Err(_) => { inflight = Some(next); break }
            }
        }
        let Some(after) = inflight else { continue };
        cuts += 1;
        // power back on: the card was torn mid-sector; re-init it and mount again
        let mut nor = fs.into_flash();
        nor.dev().host().power_on();
        let card = std::mem::replace(nor.dev().host(), MockSd::sdsc(2048));
        let blk = SdBlk::init(card).unwrap();
        let nor = BlkNor::new(blk, 4096).unwrap();
        let mut fs = Pfs::mount(nor, cfgp).unwrap_or_else(|e| panic!("variant {variant}: remount {e:?}"));
        let mut got = BTreeMap::new();
        let mut names = vec![];
        fs.list(|f| names.push(f.name().to_vec()));
        for n in names {
            let fi = fs.lookup(&n).unwrap();
            let mut v = vec![0u8; fi.size as usize];
            let mut o = 0;
            while o < v.len() { o += fs.read(fi.id, o as u32, &mut v[o..]).unwrap(); }
            got.insert(n, v);
        }
        assert!(got == model || got == after, "variant {variant} (cut after {cut_after} sector writes): recovered state is neither side of the interrupted op");
        assert_eq!(fs.audit().unwrap().1, 0);
    }
    eprintln!("pfs on sd: {cuts} torn-sector power cuts recovered");
    assert!(cuts >= 9, "cuts actually hit: {cuts}");
}

#[test]
fn nor_adapter_semantics() {
    let mut n = BlkNor::new(RamDisk::new(32, 512), 4096).unwrap();
    n.erase(0, 4096).unwrap();
    n.program(10, &[0xF0, 0x0F]).unwrap();
    n.program(10, &[0x3C, 0xFF]).unwrap(); // AND semantics
    let mut b = [0u8; 2];
    n.read(10, &mut b).unwrap();
    assert_eq!(b, [0x30, 0x0F]);
    n.program(510, &[1, 2, 3, 4]).unwrap(); // crosses a device sector
    let mut b = [0u8; 4];
    n.read(510, &mut b).unwrap();
    assert_eq!(b, [1, 2, 3, 4]);
    assert_eq!(n.erase(1, 4096), Err(nor_core::Error::Unaligned));
    assert_eq!(n.capacity(), 16384);
    assert!(n.read(16384, &mut [0u8; 1]).is_err());
}
