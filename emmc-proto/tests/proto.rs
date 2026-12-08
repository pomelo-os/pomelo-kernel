// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Host tests: the whole protocol against the mock card / host.  (A mock models the protocol, not a real device.)
use emmc_proto::cmd::{self, EraseKind};
use emmc_proto::ext_csd::{card_type as ct, ExtCsd};
use emmc_proto::init::{self, select_timing, Partition, Stage};
use emmc_proto::io;
use emmc_proto::mock::*;
use emmc_proto::*;

const GIB4: u64 = 4 << 30 >> 9;

fn host(cfg: MockConfig) -> MockHost {
    MockHost::new(MockCard::new(cfg), MockHost::full_caps())
}
fn pattern(seed: u8, n: usize) -> Vec<u8> {
    (0..n * 512).map(|i| (i as u32).wrapping_mul(2654435761).wrapping_add(seed as u32 * 977) as u8 ^ (i >> 9) as u8).collect()
}

#[test]
fn cold_init_of_4gib_card_reaches_hs400() {
    let mut h = host(MockConfig::emmc51(GIB4));
    let c = init::init(&mut h, &InitConfig::default()).expect("init");
    assert_eq!(c.user_sectors, GIB4);
    assert!(c.sector_mode);
    assert_eq!((c.timing, c.bus_width, c.ddr, c.clock), (Timing::Hs400, 8, true, 200_000_000));
    assert_eq!(c.attempts, 1);
    assert!(c.cache_on && c.use_cmd23);
    let e = c.ext.unwrap();
    assert_eq!(e.boot_bytes(), 4 << 20);
    assert_eq!(c.partition_sectors(Partition::Boot1), 8192);
    assert_eq!(c.partition_sectors(Partition::Rpmb), 8192);
    assert_eq!(c.cid.product_name(), "MOCK16");
    assert_eq!(c.cid.manufacturer(), "Samsung");
    assert_eq!(c.cid.psn, 0x1234_5678);
    assert_eq!(c.cid.date(8), (2023, 5));
    // Every CMD6 is followed by CMD13 (the HS200 one after tuning, CMD21 being the host's tuning marker).
    let l = &h.log;
    let mut n6 = 0;
    for i in 0..l.len() {
        if l[i] == 6 {
            n6 += 1;
            assert!(l[i + 1] == 13 || l[i + 1] == 21, "CMD6 at {i} followed by {}", l[i + 1]);
        }
    }
    assert!(n6 >= 6, "switches: {n6}");
    // Sequence prefix: CMD0, CMD1.., CMD2, CMD3, CMD9, CMD7, CMD8.
    let pos = |x: u8| l.iter().position(|&c| c == x).unwrap();
    assert!(pos(0) < pos(1) && pos(1) < pos(2) && pos(2) < pos(3) && pos(3) < pos(9) && pos(9) < pos(7) && pos(7) < pos(8));
    // Bulk data at the top of a 4 GiB card works (sector addresses above 2^22).
    let mut c = c;
    let d = pattern(3, 40);
    io::write(&mut h, &mut c, Partition::User, GIB4 - 40, &d).unwrap();
    let mut back = vec![0u8; 40 * 512];
    io::read(&mut h, &mut c, Partition::User, GIB4 - 40, &mut back).unwrap();
    assert_eq!(d, back);
    assert_eq!(io::read(&mut h, &mut c, Partition::User, GIB4 - 39, &mut back), Err(Error::OutOfRange));
}

#[test]
fn host_capabilities_limit_the_mode() {
    for (caps, want) in [
        (HostCaps { max_bus_width: 4, hs400: false, hs200: false, ..MockHost::full_caps() }, (Timing::Ddr52, 4, true)),
        (HostCaps { max_bus_width: 8, hs400: false, ..MockHost::full_caps() }, (Timing::Hs200, 8, false)),
        (HostCaps { max_bus_width: 4, hs400: true, ..MockHost::full_caps() }, (Timing::Hs200, 4, false)), // HS400 needs 8 bits
        (HostCaps { max_bus_width: 1, ..MockHost::full_caps() }, (Timing::HighSpeed, 1, false)),
        (HostCaps { max_bus_width: 8, hs: false, ddr52: false, hs200: false, hs400: false, max_clock: 0, cmd23: false }, (Timing::Legacy, 8, false)),
    ] {
        let mut h = MockHost::new(MockCard::new(MockConfig::emmc51(1 << 20)), caps);
        let mut c = init::init(&mut h, &InitConfig::default()).unwrap();
        assert_eq!((c.timing, c.bus_width, c.ddr), want, "{caps:?}");
        let d = pattern(1, 9);
        io::write(&mut h, &mut c, Partition::User, 5, &d).unwrap();
        let mut b = vec![0; 9 * 512];
        io::read(&mut h, &mut c, Partition::User, 5, &mut b).unwrap();
        assert_eq!(b, d);
    }
    // A board clock limit is honoured.
    let caps = HostCaps { max_clock: 50_000_000, hs400: false, hs200: false, ..MockHost::full_caps() };
    let mut h = MockHost::new(MockCard::new(MockConfig::emmc51(1 << 20)), caps);
    assert!(init::init(&mut h, &InitConfig::default()).unwrap().clock <= 50_000_000);
}

#[test]
fn card_that_rejects_hs200_falls_back() {
    let mut cfg = MockConfig::emmc51(1 << 20);
    cfg.reject_hs200 = true;
    let mut h = host(cfg);
    let mut c = init::init(&mut h, &InitConfig::default()).unwrap();
    assert_eq!(c.timing, Timing::Ddr52);
    assert!(c.attempts >= 2);
    let d = pattern(9, 33);
    io::write(&mut h, &mut c, Partition::User, 100, &d).unwrap();
    let mut b = vec![0; 33 * 512];
    io::read(&mut h, &mut c, Partition::User, 100, &mut b).unwrap();
    assert_eq!(b, d);
}

#[test]
fn tuning_failure_falls_back() {
    let mut h = host(MockConfig::emmc51(1 << 20));
    h.tune_fails = true;
    let c = init::init(&mut h, &InitConfig::default()).unwrap();
    assert_eq!(c.timing, Timing::Ddr52);
    // Limiting the configuration works too.
    let mut h = host(MockConfig::emmc51(1 << 20));
    let c = init::init(&mut h, &InitConfig { max_timing: Timing::HighSpeed, ..InitConfig::default() }).unwrap();
    assert_eq!((c.timing, c.ddr), (Timing::HighSpeed, false));
}

#[test]
fn broken_8bit_bus_falls_back_to_4() {
    let mut cfg = MockConfig::emmc51(1 << 20);
    cfg.broken_8bit = true;
    let mut h = host(cfg);
    let c = init::init(&mut h, &InitConfig::default()).unwrap();
    assert_eq!(c.bus_width, 4);
    assert_eq!(c.timing, Timing::Hs200);
}

#[test]
fn card_that_never_leaves_busy_times_out() {
    let mut cfg = MockConfig::emmc51(1 << 20);
    cfg.cmd1_never_ready = true;
    let mut h = host(cfg);
    assert_eq!(init::init(&mut h, &InitConfig::default()).unwrap_err(), InitError { stage: Stage::Cmd1, error: Error::Timeout });
    assert!(h.delayed_us < 3_000_000, "waited {} us", h.delayed_us);
    // Stuck busy after a SWITCH.
    let mut cfg = MockConfig::emmc51(1 << 20);
    cfg.stuck_busy = true;
    let mut h = host(cfg);
    let e = init::init(&mut h, &InitConfig::default()).unwrap_err();
    assert_eq!(e.error, Error::Timeout);
    assert!(h.delayed_us < 30_000_000, "waited {} us", h.delayed_us);
    assert!(h.log.len() < 4096, "bounded command count");
}

#[test]
fn garbage_ext_csd_is_rejected() {
    let mut cfg = MockConfig::emmc51(1 << 20);
    cfg.garbage_ext_csd = true;
    let mut h = host(cfg);
    assert_eq!(init::init(&mut h, &InitConfig::default()).unwrap_err(), InitError { stage: Stage::ExtCsd, error: Error::Invalid });
    // Direct parse of single-field corruption.
    let mut b = [0u8; 512];
    b[192] = 8;
    b[196] = 3;
    b[212] = 1;
    assert!(ExtCsd::parse(&b).is_ok());
    let mut x = b;
    x[192] = 200;
    assert_eq!(ExtCsd::parse(&x), Err(Error::Invalid));
    let mut x = b;
    x[196] = 0;
    assert_eq!(ExtCsd::parse(&x), Err(Error::Invalid));
    let mut x = b;
    x[168] = 255;
    assert_eq!(ExtCsd::parse(&x), Err(Error::Invalid));
    let mut x = b;
    x[183] = 4;
    assert_eq!(ExtCsd::parse(&x), Err(Error::Invalid));
    // all-0xff and all-zero
    assert!(ExtCsd::parse(&[0xff; 512]).is_err());
    assert!(ExtCsd::parse(&[0; 512]).is_err());
    // A sector-mode card reporting SEC_COUNT 0.
    let mut h = host(MockConfig::emmc51(0));
    assert_eq!(init::init(&mut h, &InitConfig::default()).unwrap_err().stage, Stage::ExtCsd);
}

#[test]
fn ext_csd_fields() {
    let mut b = [0u8; 512];
    b[192] = 8;
    b[196] = ct::HS26 | ct::HS52 | ct::DDR52_1V8_3V | ct::HS200_1V8 | ct::HS400_1V8;
    b[212..216].copy_from_slice(&0x00e9_0000u32.to_le_bytes()); // 15 269 888 sectors = 7.28 GiB
    b[226] = 16;
    b[168] = 32;
    b[143..146].copy_from_slice(&[2, 0, 0]);
    b[224] = 8;
    b[221] = 4;
    b[231] = 0x11;
    b[249..253].copy_from_slice(&1024u32.to_le_bytes());
    b[268] = 3;
    b[269] = 11;
    b[267] = 2;
    b[179] = 0x49;
    let e = ExtCsd::parse(&b).unwrap();
    assert_eq!(e.user_sectors(), 0x00e9_0000);
    assert_eq!(e.boot_bytes(), 2 << 20);
    assert_eq!(e.rpmb_bytes(), 4 << 20);
    assert_eq!(e.gp_bytes(0), 2 * 4 * 8 * 512 * 1024);
    assert_eq!(e.gp_bytes(1), 0);
    assert_eq!(e.gp_bytes(9), 0);
    assert_eq!(e.erase_group_sectors(), 8192);
    assert!(e.trim_supported() && e.secure_erase_supported() && e.discard_supported() && e.cache_supported());
    assert!(e.hs200() && e.hs400() && e.ddr52() && e.hs52());
    assert_eq!(ExtCsd::life_time_percent_used(e.life_time_est_a), Some(30));
    assert_eq!(ExtCsd::life_time_percent_used(e.life_time_est_b), Some(100));
    assert_eq!(ExtCsd::life_time_percent_used(0), None);
    assert_eq!(ExtCsd::life_time_percent_used(12), None);
    assert!(e.pre_eol_name().starts_with("warning"));
    assert_eq!(e.partition_config, 0x49);
}

#[test]
fn csd_cid_ocr_parsing() {
    let c = MockCard::new(MockConfig::emmc51(GIB4));
    let mut c = c;
    c.cmd(0, 0).unwrap();
    let mut ocr = 0;
    for _ in 0..5 {
        ocr = c.cmd(1, 0x40ff_8000).unwrap()[0];
    }
    let o = regs::Ocr::parse(ocr).unwrap();
    assert!(o.busy_done && o.sector_mode);
    assert_eq!(regs::Ocr::parse(3 << 29), Err(Error::Invalid));
    let cid = regs::Cid::parse(&c.cmd(2, 0).unwrap());
    assert_eq!(cid.mid, 0x15);
    assert_eq!(&cid.pnm, b"MOCK16");
    c.cmd(3, 1 << 16).unwrap();
    let csd = regs::Csd::parse(&c.cmd(9, 1 << 16).unwrap()).unwrap();
    assert!(csd.needs_ext_csd_capacity());
    assert_eq!(csd.spec_vers, 4);
    // Garbage CSD (all ones): reserved SPEC_VERS.
    assert_eq!(regs::Csd::parse(&[!0; 4]), Err(Error::Invalid));
    // Product-name hygiene.
    let mut cid2 = cid;
    cid2.pnm = [b'A', 0xff, b'B', 0, 0, 0];
    assert_eq!(cid2.product_name(), "A?B");
}

#[test]
fn byte_addressed_small_card_and_old_card() {
    let mut cfg = MockConfig::emmc51(1 << 20); // 512 MiB
    cfg.sector_mode = false;
    let mut h = host(cfg);
    let mut c = init::init(&mut h, &InitConfig::default()).unwrap();
    assert!(!c.sector_mode);
    assert_eq!(c.user_sectors, 1 << 20);
    let d = pattern(5, 4);
    io::write(&mut h, &mut c, Partition::User, 77, &d).unwrap();
    assert_eq!(h.card.sector(0, 77)[..], d[..512]);
    let mut b = vec![0; 4 * 512];
    io::read(&mut h, &mut c, Partition::User, 77, &mut b).unwrap();
    assert_eq!(b, d);
    // MMC 3.x: no EXT_CSD.
    let mut cfg = MockConfig::emmc51(1 << 18);
    cfg.sector_mode = false;
    cfg.spec_vers = 3;
    let mut h = host(cfg);
    let c = init::init(&mut h, &InitConfig::default()).unwrap();
    assert!(c.ext.is_none());
    assert_eq!((c.bus_width, c.timing), (1, Timing::Legacy));
}

#[test]
fn partitions_multiblock_and_bounds() {
    let mut h = host(MockConfig::emmc51(1 << 20));
    let mut c = init::init(&mut h, &InitConfig::default()).unwrap();
    // Distinct contents in user, boot1, boot2, rpmb at the same sector number.
    for (p, part, seed) in [(Partition::User, 0u8, 1u8), (Partition::Boot1, 1, 2), (Partition::Boot2, 2, 3), (Partition::Rpmb, 3, 4)] {
        let d = pattern(seed, 3);
        io::write(&mut h, &mut c, p, 4, &d).unwrap();
        assert_eq!(h.card.sector(part, 5)[..], d[512..1024]);
        assert_eq!(c.access, p);
    }
    for (p, seed) in [(Partition::User, 1u8), (Partition::Boot1, 2), (Partition::Boot2, 3), (Partition::Rpmb, 4)] {
        let mut b = vec![0; 3 * 512];
        io::read(&mut h, &mut c, p, 4, &mut b).unwrap();
        assert_eq!(b, pattern(seed, 3));
    }
    // PARTITION_CONFIG on the card reflects the last access; boot-enable bits are preserved.
    assert_eq!(h.card.ext[179] & 7, 3);
    // Boot partition end: sector 8191 is the last of 4 MiB.
    let mut one = [0u8; 512];
    io::read(&mut h, &mut c, Partition::Boot1, 8191, &mut one).unwrap();
    assert_eq!(io::read(&mut h, &mut c, Partition::Boot1, 8192, &mut one), Err(Error::OutOfRange));
    assert_eq!(io::read(&mut h, &mut c, Partition::User, (1 << 20) - 1, &mut vec![0; 1024]), Err(Error::OutOfRange));
    assert_eq!(io::read(&mut h, &mut c, Partition::User, u64::MAX, &mut one), Err(Error::OutOfRange));
    assert_eq!(io::read(&mut h, &mut c, Partition::User, 0, &mut vec![0; 100]), Err(Error::Invalid));
    assert!(io::read(&mut h, &mut c, Partition::Gp(0), 0, &mut one).is_err()); // the mock card has no GP storage
    // A failed access did not leave a bad partition selected.
    let mut b = vec![0; 2 * 512];
    io::read(&mut h, &mut c, Partition::User, 4, &mut b).unwrap();
    assert_eq!(b, pattern(1, 3)[..1024]);
    // Multi-block with CMD23, larger than one chunk.
    let before = h.card.stats.cmd23;
    let big = pattern(7, 2500);
    io::write(&mut h, &mut c, Partition::User, 1000, &big).unwrap();
    let mut back = vec![0; 2500 * 512];
    io::read(&mut h, &mut c, Partition::User, 1000, &mut back).unwrap();
    assert_eq!(big, back);
    assert_eq!(h.card.stats.cmd23 - before, 6); // 3 chunks written + 3 read
    assert_eq!(h.card.stats.multi_without_cmd23, 0);
}

#[test]
fn no_cmd23_when_host_cannot() {
    let caps = HostCaps { cmd23: false, ..MockHost::full_caps() };
    let mut h = MockHost::new(MockCard::new(MockConfig::emmc51(1 << 16)), caps);
    let mut c = init::init(&mut h, &InitConfig::default()).unwrap();
    assert!(!c.use_cmd23);
    let d = pattern(2, 8);
    io::write(&mut h, &mut c, Partition::User, 0, &d).unwrap();
    assert_eq!(h.card.stats.cmd23, 0);
    assert_eq!(h.card.stats.multi_without_cmd23, 1);
}

#[test]
fn bootrom_left_boot_access_is_reset() {
    let mut cfg = MockConfig::emmc51(1 << 16);
    cfg.initial_partition_config = 0x48 | 1; // boot1 enabled for boot, access boot1
    let mut h = host(cfg);
    let mut c = init::init(&mut h, &InitConfig::default()).unwrap();
    assert_eq!(h.card.ext[179], 0x48);
    io::write(&mut h, &mut c, Partition::User, 0, &pattern(1, 1)).unwrap();
    assert_eq!(h.card.sector(0, 0)[..], pattern(1, 1)[..]);
}

#[test]
fn erase_trim_discard_flush() {
    let mut h = host(MockConfig::emmc51(1 << 20));
    let mut c = init::init(&mut h, &InitConfig::default()).unwrap();
    io::write(&mut h, &mut c, Partition::User, 8190, &pattern(1, 8200)).unwrap();
    io::erase(&mut h, &mut c, EraseKind::Trim, 8192, 10).unwrap();
    assert_eq!(h.card.sector(0, 8192), [0; 512]);
    assert_eq!(h.card.sector(0, 8201), [0; 512]);
    assert_ne!(h.card.sector(0, 8202), [0; 512]);
    io::erase(&mut h, &mut c, EraseKind::Discard, 8202, 1).unwrap();
    assert_eq!(h.card.sector(0, 8202), [0; 512]);
    // Plain erase needs erase-group alignment (8 * 1024 sectors).
    assert_eq!(io::erase(&mut h, &mut c, EraseKind::Erase, 8192, 10), Err(Error::Invalid));
    io::erase(&mut h, &mut c, EraseKind::Erase, 8192, 8192).unwrap();
    assert_eq!(h.card.sector(0, 9000), [0; 512]);
    assert_eq!(io::erase(&mut h, &mut c, EraseKind::Trim, (1 << 20) - 1, 2), Err(Error::OutOfRange));
    assert_eq!(io::erase(&mut h, &mut c, EraseKind::Trim, u64::MAX, 2), Err(Error::OutOfRange));
    assert_eq!(io::erase(&mut h, &mut c, EraseKind::SecureErase, 0, 8192), Err(Error::Unsupported)); // mock has no SEC_ER_EN
    // Erase works while a boot partition was selected last.
    io::read(&mut h, &mut c, Partition::Boot1, 0, &mut [0u8; 512]).unwrap();
    io::erase(&mut h, &mut c, EraseKind::Trim, 0, 4).unwrap();
    assert_eq!(c.access, Partition::User);
    // Flush.
    io::flush_cache(&mut h, &mut c).unwrap();
    assert_eq!(h.card.stats.flushes, 1);
    // A card without trim.
    let mut cfg = MockConfig::emmc51(1 << 16);
    cfg.trim = false;
    cfg.cache_kib = 0;
    let mut h = host(cfg);
    let mut c = init::init(&mut h, &InitConfig::default()).unwrap();
    assert_eq!(io::erase(&mut h, &mut c, EraseKind::Trim, 0, 1), Err(Error::Unsupported));
    assert!(!c.cache_on);
    io::flush_cache(&mut h, &mut c).unwrap();
    assert_eq!(h.card.stats.flushes, 0);
}

#[test]
fn command_builders() {
    assert_eq!(cmd::switch_arg(185, 2), 0x03b9_0200);
    assert_eq!(cmd::switch_arg(179, 0x49), 0x03b3_4900);
    assert_eq!(cmd::bus_width_value(8, true), Some(6));
    assert_eq!(cmd::bus_width_value(1, true), None);
    assert_eq!(cmd::bus_width_value(4, false), Some(1));
    assert_eq!(cmd::erase_arg(EraseKind::Trim), 1);
    assert_eq!(cmd::erase_arg(EraseKind::Discard), 3);
    assert_eq!(cmd::erase_arg(EraseKind::SecureErase), 0x8000_0000);
    assert_eq!(cmd::addr_arg(true, 123), Ok(123));
    assert_eq!(cmd::addr_arg(false, 123), Ok(123 * 512));
    assert_eq!(cmd::addr_arg(false, 1 << 23), Err(Error::OutOfRange)); // 4 GiB in bytes
    assert_eq!(cmd::addr_arg(true, 1 << 32), Err(Error::OutOfRange));
    assert_eq!(io::partition_config_value(0x48, Partition::Boot2), 0x4a);
    assert_eq!(io::partition_config_value(0x4b, Partition::User), 0x48);
    assert_eq!(Partition::Gp(2).access_bits(), 6);
    assert_eq!(cmd::set_block_count_arg(0x1_0005), 5);
    assert!(cmd::r1_check(1 << 7).is_err() && cmd::r1_check(1 << 19).is_err() && cmd::r1_check(1 << 25).is_ok());
}

#[test]
fn timing_selection() {
    let mut b = [0u8; 512];
    b[192] = 8;
    b[212] = 1;
    let full = MockHost::full_caps();
    for (card, caps, width, limit, want) in [
        (0x17u8, full, 8, Timing::Hs400, Timing::Hs200), // HS400 bit absent: HS200
        (0xd7, full, 8, Timing::Hs400, Timing::Hs400),
        (0xd7, full, 4, Timing::Hs400, Timing::Hs200),
        (0xd7, full, 1, Timing::Hs400, Timing::HighSpeed),
        (0xd7, full, 8, Timing::Ddr52, Timing::Ddr52),
        (0x03, full, 8, Timing::Hs400, Timing::HighSpeed),
        (0x01, full, 8, Timing::Hs400, Timing::HighSpeed),
        (0x03, HostCaps { hs: false, ..full }, 8, Timing::Hs400, Timing::Legacy),
        (0xd7, HostCaps { hs200: false, hs400: false, ddr52: false, ..full }, 8, Timing::Hs400, Timing::HighSpeed),
    ] {
        b[196] = card;
        let e = ExtCsd::parse(&b).unwrap();
        assert_eq!(select_timing(&e, &caps, width, limit), want, "card {card:#x} {caps:?} w{width}");
    }
}
