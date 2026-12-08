use nor_core::crc::crc32_le;
use nor_core::md5::md5;
use nor_core::{Error, NorFlash};
use nor_part::ota::*;
use nor_part::table::*;

use nor_sim::*;
use std::sync::atomic::{AtomicU64, Ordering};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn checksums_known_vectors() {
    assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(hex(&md5(b"The quick brown fox jumps over the lazy dog")), "9e107d9d372bb6826bd81d3542a419d6");
    let long = vec![b'a'; 1000];
    assert_eq!(hex(&md5(&long)), "cabe45dcc9ae5b66ba86600cca6b8ba8");
    assert_eq!(crc32_le(0, b"123456789"), 0xCBF4_3926);
}

pub fn std_table() -> Table {
    let mut t = Table::new();
    t.push(Entry::new("nvs", TYPE_DATA, SUB_DATA_NVS, 0x9000, 0x6000, 0)).unwrap();
    t.push(Entry::new("otadata", TYPE_DATA, SUB_DATA_OTA, 0xF000, 0x2000, 0)).unwrap();
    t.push(Entry::new("phy_init", TYPE_DATA, SUB_DATA_PHY, 0x11000, 0x1000, 0)).unwrap();
    t.push(Entry::new("factory", TYPE_APP, SUB_APP_FACTORY, 0x20000, 0x40000, 0)).unwrap();
    t.push(Entry::new("ota_0", TYPE_APP, SUB_APP_OTA_MIN, 0x60000, 0x40000, 0)).unwrap();
    t.push(Entry::new("ota_1", TYPE_APP, SUB_APP_OTA_MIN + 1, 0xA0000, 0x40000, 0)).unwrap();
    t.push(Entry::new("storage", TYPE_DATA, SUB_DATA_SPIFFS, 0xE0000, 0x100000, 0)).unwrap();
    t.push(Entry::new("kv", TYPE_DATA, SUB_DATA_NORLOG, 0x1E0000, 0x20000, FLAG_ENCRYPTED)).unwrap();
    t
}

fn flash4m() -> SimNor {
    SimNor::new(SimConfig::small(1 << 22, 4096, 256))
}

#[test]
fn table_roundtrip_and_lookup() {
    let t = std_table();
    let mut f = flash4m();
    t.write(&mut f).unwrap();
    let r = Table::read(&mut f, ParseOpts::default()).unwrap();
    assert_eq!(r.entries(), t.entries());
    assert_eq!(r.find(TYPE_DATA, SUB_DATA_OTA).unwrap().0, 1);
    assert_eq!(r.find_name("ota_1").unwrap().1.offset, 0xA0000);
    assert_eq!(r.ota_count(), 2);
    assert!(r.find(TYPE_APP, SUB_APP_TEST).is_none());
    // raw layout facts of the ESP format
    let mut raw = [0u8; TABLE_LEN];
    f.read(TABLE_OFFSET, &mut raw).unwrap();
    assert_eq!(&raw[0..2], &[0xAA, 0x50]);
    assert_eq!(&raw[2..4], &[1, 2]);
    assert_eq!(&raw[8 * 32..8 * 32 + 2], &[0xEB, 0xEB]);
    assert_eq!(&raw[8 * 32 + 16..9 * 32], &md5(&raw[..8 * 32]));
    assert!(raw[9 * 32..].iter().all(|&b| b == 0xFF));
    // partition regions
    let mut p = r.open(&mut f, 3, true).unwrap();
    assert_eq!(p.capacity(), 0x40000);
    assert_eq!(p.program(0x40000, &[0]), Err(Error::OutOfBounds));
    p.erase(0, 4096).unwrap();
    p.program(0, b"hi").unwrap();
    let ro = Table::parse(&raw, ParseOpts::default()).unwrap();
    let mut t2 = ro.clone();
    t2.push(Entry::new("ro", TYPE_DATA, SUB_DATA_FAT, 0x300000, 0x1000, FLAG_READONLY)).unwrap();
    let mut q = t2.open(&mut f, 8, false).unwrap();
    assert_eq!(q.program(0, &[0]), Err(Error::WriteProtected));
    assert!(matches!(t2.open(&mut f, 8, true), Err(PartError::ReadOnly)));
    assert!(matches!(t2.open(&mut f, 99, false), Err(PartError::NotFound)));
}

#[test]
fn table_rejections() {
    let good = std_table();
    let mut raw = [0u8; TABLE_LEN];
    good.to_bytes(&mut raw);
    assert!(Table::parse(&raw, ParseOpts::default()).is_ok());
    // md5 corruption
    let mut r = raw;
    r[10] ^= 1;
    assert_eq!(Table::parse(&r, ParseOpts::default()).unwrap_err(), PartError::BadMd5);
    // missing md5
    let mut r = raw;
    r[8 * 32..9 * 32].fill(0xFF);
    assert_eq!(Table::parse(&r, ParseOpts::default()).unwrap_err(), PartError::MissingMd5);
    assert!(Table::parse(&r, ParseOpts { require_md5: false }).is_ok());
    // bad magic
    let mut r = raw;
    r[3 * 32] = 0x12;
    assert_eq!(Table::parse(&r, ParseOpts::default()).unwrap_err(), PartError::BadMagic(3));
    // truncated
    assert_eq!(Table::parse(&raw[..100], ParseOpts::default()).unwrap_err(), PartError::Truncated);
    // geometry
    let flash = 1u32 << 22;
    let mut t = std_table();
    assert!(t.validate(flash).is_ok());
    assert_eq!(t.validate(0x100000).unwrap_err(), PartError::OutOfFlash(6));
    let mut bad = Table::new();
    bad.push(Entry::new("a", TYPE_DATA, 2, 0x9000, 0x2000, 0)).unwrap();
    bad.push(Entry::new("b", TYPE_DATA, 3, 0xA000, 0x2000, 0)).unwrap();
    assert_eq!(bad.validate(flash).unwrap_err(), PartError::Overlap(0, 1));
    let mut bad = Table::new();
    bad.push(Entry::new("a", TYPE_APP, 0, 0x11000, 0x10000, 0)).unwrap();
    assert_eq!(bad.validate(flash).unwrap_err(), PartError::Misaligned(0));
    let mut bad = Table::new();
    bad.push(Entry::new("a", TYPE_DATA, 2, 0x8000, 0x1000, 0)).unwrap();
    assert_eq!(bad.validate(flash).unwrap_err(), PartError::Reserved(0));
    let mut bad = Table::new();
    bad.push(Entry::new("a", TYPE_DATA, 2, 0x9000, 0, 0)).unwrap();
    assert_eq!(bad.validate(flash).unwrap_err(), PartError::ZeroSize(0));
    let mut bad = Table::new();
    bad.push(Entry::new("a", TYPE_DATA, 2, 0xFFFF_F000, 0x2000, 0)).unwrap();
    assert_eq!(bad.validate(flash).unwrap_err(), PartError::OutOfFlash(0)); // wraps u32
    let mut bad = Table::new();
    bad.push(Entry::new("a", TYPE_DATA, 2, 0x9000, 0x1000, 0)).unwrap();
    bad.push(Entry::new("a", TYPE_DATA, 3, 0xA000, 0x1000, 0)).unwrap();
    assert_eq!(bad.validate(flash).unwrap_err(), PartError::DuplicateName(0, 1));
    let mut bad = Table::new();
    bad.push(Entry::new("a\u{1}b", TYPE_DATA, 2, 0x9000, 0x1000, 0)).unwrap();
    assert_eq!(bad.validate(flash).unwrap_err(), PartError::BadName(0));
    let mut bad = Table::new();
    bad.push(Entry::new("o1", TYPE_APP, SUB_APP_OTA_MIN + 1, 0x20000, 0x10000, 0)).unwrap();
    assert_eq!(bad.validate(flash).unwrap_err(), PartError::BadOtaSlots);
    // table with 95 entries + too many
    let mut big = Table::new();
    for i in 0..95 {
        big.push(Entry::new(&format!("p{i}"), TYPE_DATA, 0x40, 0x9000 + i * 0x1000, 0x1000, 0)).unwrap();
    }
    assert_eq!(big.push(Entry::EMPTY), Err(PartError::TooMany));
    let mut raw = [0u8; TABLE_LEN];
    big.to_bytes(&mut raw);
    let back = Table::parse(&raw, ParseOpts::default()).unwrap();
    assert_eq!(back.len(), 95);
    t.push(Entry::new("x", 1, 1, 0x300000, 0x1000, 0)).unwrap();
}

// ---- OTA ------------------------------------------------------------------------------------------------------------

const IMG_LEN: usize = 3000;

fn image(version: u32) -> Vec<u8> {
    let mut r = Rng::new(version as u64 + 77);
    let mut payload = vec![0u8; IMG_LEN];
    r.fill(&mut payload);
    let mut img = Vec::new();
    img.extend_from_slice(b"IMG1");
    img.extend_from_slice(&version.to_le_bytes());
    img.extend_from_slice(&(IMG_LEN as u32).to_le_bytes());
    img.extend_from_slice(&crc32_le(0, &payload).to_le_bytes());
    img.extend_from_slice(&payload);
    img
}

/// The caller-supplied check: header magic + length + CRC of the payload.  Returns the version through `seen`.
struct ImgVerifier {
    rejected: u32,
}
impl Verifier for ImgVerifier {
    fn verify(&mut self, _slot: &SlotInfo, img: &mut dyn NorFlash) -> Result<(), VerifyError> {
        let mut h = [0u8; 16];
        img.read(0, &mut h).map_err(VerifyError::Io)?;
        let len = u32::from_le_bytes([h[8], h[9], h[10], h[11]]) as usize;
        if &h[0..4] != b"IMG1" || len == 0 || len + 16 > img.capacity() as usize {
            self.rejected += 1;
            return Err(VerifyError::Rejected);
        }
        let mut c = nor_core::crc::Crc32::new();
        let mut buf = [0u8; 128];
        let mut off = 0;
        while off < len {
            let n = (len - off).min(128);
            img.read(16 + off as u32, &mut buf[..n]).map_err(VerifyError::Io)?;
            c.feed(&buf[..n]);
            off += n;
        }
        if c.finish() != u32::from_le_bytes([h[12], h[13], h[14], h[15]]) {
            self.rejected += 1;
            return Err(VerifyError::Rejected);
        }
        Ok(())
    }
}

fn slot_version(f: &mut SimNor, s: &SlotInfo) -> u32 {
    let mut h = [0u8; 8];
    f.read(s.offset, &mut h).unwrap();
    u32::from_le_bytes([h[4], h[5], h[6], h[7]])
}

fn setup(rollback: bool) -> (SimNor, Table, Layout) {
    let mut f = flash4m();
    let t = std_table();
    t.write(&mut f).unwrap();
    let l = Layout::from_table(&t, rollback).unwrap();
    // factory image v1
    f.erase(0x20000, 0x1000).unwrap();
    f.program(0x20000, &image(1)).unwrap();
    (f, t, l)
}

fn install(f: &mut SimNor, l: &Layout, slot: u8, version: u32, running: SlotKind) -> Result<(), Error> {
    let img = image(version);
    let mut w = OtaWriter::begin(l, slot, img.len() as u32, Some(running))?;
    for c in img.chunks(700) {
        w.write(f, c)?;
    }
    let idx = w.finish()?;
    let v = verify_slot(f, l, idx, &mut ImgVerifier { rejected: 0 })?;
    set_boot(f, l, &v)
}

#[test]
fn ota_flow_with_rollback() {
    let (mut f, _t, l) = setup(true);
    let mut v = ImgVerifier { rejected: 0 };
    let b = select_boot(&mut f, &l, &mut v).unwrap();
    assert_eq!((b.slot().kind, b.state), (SlotKind::Factory, BootState::Factory));
    assert!(otadata_blank(&mut f, &l).unwrap());
    // update 1: ota_0
    install(&mut f, &l, l.next_update_slot(b.slot().kind).unwrap(), 2, b.slot().kind).unwrap();
    let b = select_boot(&mut f, &l, &mut v).unwrap();
    assert_eq!((b.slot().kind, b.state, b.seq()), (SlotKind::Ota(0), BootState::PendingVerify, Some(1)));
    // not confirmed -> next boot rolls back to factory
    let b2 = select_boot(&mut f, &l, &mut v).unwrap();
    assert_eq!(b2.slot().kind, SlotKind::Factory);
    // try again, this time confirm
    assert_eq!(slot_version(&mut f, &b.slot()), 2);
    install(&mut f, &l, 0, 3, SlotKind::Factory).unwrap();
    let b = select_boot(&mut f, &l, &mut v).unwrap();
    assert_eq!((b.slot().kind, b.state), (SlotKind::Ota(0), BootState::PendingVerify));
    assert_eq!(b.seq(), Some(3)); // seq 2 was the aborted one? (slot of seq 1 is ota_0 again: seq 3 -> (3-1)%2=0)
    assert_eq!(set_boot_busy(&mut f, &l), Err(Error::Busy));
    mark_valid(&mut f, &l, &b).unwrap();
    let b = select_boot(&mut f, &l, &mut v).unwrap();
    assert_eq!((b.slot().kind, b.state), (SlotKind::Ota(0), BootState::Confirmed));
    assert_eq!(slot_version(&mut f, &b.slot()), 3);
    // update 2 to ota_1, confirmed
    assert_eq!(l.next_update_slot(b.slot().kind), Some(1));
    assert_eq!(OtaWriter::begin(&l, 0, 100, Some(SlotKind::Ota(0))).err(), Some(Error::Busy));
    install(&mut f, &l, 1, 4, SlotKind::Ota(0)).unwrap();
    let b = select_boot(&mut f, &l, &mut v).unwrap();
    assert_eq!(b.slot().kind, SlotKind::Ota(1));
    mark_valid(&mut f, &l, &b).unwrap();
    // corrupt ota_1 -> falls back to ota_0 (v3) and marks ota_1 invalid
    f.mem_mut()[0xA0000 + 100] ^= 0x10;
    let b = select_boot(&mut f, &l, &mut v).unwrap();
    assert_eq!(b.slot().kind, SlotKind::Ota(0));
    assert_eq!(slot_version(&mut f, &b.slot()), 3);
    assert!(v.rejected > 0);
    // application declares the running image bad
    mark_invalid(&mut f, &l, &b).unwrap();
    let b = select_boot(&mut f, &l, &mut v).unwrap();
    assert_eq!(b.slot().kind, SlotKind::Factory);
    // a verifier that rejects everything -> NoBootable, never a boot
    let mut deny = |_: &SlotInfo, _: &mut dyn NorFlash| Err(VerifyError::Rejected);
    assert_eq!(select_boot(&mut f, &l, &mut deny).err(), Some(Error::NoBootable));
    // oversize/zero images refused
    assert_eq!(OtaWriter::begin(&l, 1, 0x40001, None).err(), Some(Error::OutOfBounds));
    assert_eq!(OtaWriter::begin(&l, 2, 10, None).err(), Some(Error::NotFound));
    // verify_slot refuses an empty slot
    f.erase(0x60000, 0x1000).unwrap();
    assert_eq!(verify_slot(&mut f, &l, 0, &mut v).err(), Some(Error::VerifyRejected));
}

fn set_boot_busy(f: &mut SimNor, l: &Layout) -> Result<(), Error> {
    let mut v = ImgVerifier { rejected: 0 };
    let vs = verify_slot(f, l, 1, &mut v);
    match vs {
        Ok(vs) => set_boot(f, l, &vs),
        Err(_) => {
            // slot 1 may be empty at this point of the test: install something valid first
            install_raw(f, 1, 9);
            let vs = verify_slot(f, l, 1, &mut v).unwrap();
            set_boot(f, l, &vs)
        }
    }
}
fn install_raw(f: &mut SimNor, slot: u8, ver: u32) {
    let off = if slot == 0 { 0x60000 } else { 0xA0000 };
    f.erase(off, 0x1000).unwrap();
    f.program(off, &image(ver)).unwrap();
}

#[test]
fn ota_without_rollback_boots_unconfirmed() {
    let (mut f, _t, l) = setup(false);
    let mut v = ImgVerifier { rejected: 0 };
    install(&mut f, &l, 0, 2, SlotKind::Factory).unwrap();
    let b = select_boot(&mut f, &l, &mut v).unwrap();
    assert_eq!((b.slot().kind, b.state), (SlotKind::Ota(0), BootState::Confirmed));
    let b = select_boot(&mut f, &l, &mut v).unwrap();
    assert_eq!(b.slot().kind, SlotKind::Ota(0));
}

#[test]
fn otadata_record_validation() {
    let r = Record { seq: 5, state: STATE_VALID };
    let e = r.encode();
    assert_eq!(Record::decode(&e), Some(r));
    let mut b = e;
    b[1] ^= 1;
    assert_eq!(Record::decode(&b), None);
    assert_eq!(Record::decode(&[0xFF; 32]), None);
    assert_eq!(Record::decode(&Record { seq: 0, state: 0 }.encode()), None);
    // the crc is the ESP one: crc32_le(0xFFFFFFFF, seq_le)
    assert_eq!(u32::from_le_bytes([e[28], e[29], e[30], e[31]]), crc32_le(u32::MAX, &5u32.to_le_bytes()));
}

static OTA_CUTS: AtomicU64 = AtomicU64::new(0);

/// Scenario with several updates, boots and confirmations.  `committed` / `inflight` track what a boot after a cut
/// may legally be.  Returns Err(PowerLoss) when the cut happened.
struct Track {
    prev: u32,
    confirmed: u32,
    inflight: u32,
}

fn scenario(f: &mut SimNor, l: &Layout, tr: &mut Track) -> Result<(), Error> {
    let mut v = ImgVerifier { rejected: 0 };
    let mut running = SlotKind::Factory;
    let mut ver = 1u32;
    for round in 0..5 {
        let next = l.next_update_slot(running).unwrap();
        ver += 1;
        tr.inflight = ver;
        install(f, l, next, ver, running)?;
        let b = select_boot(f, l, &mut v)?;
        assert_eq!(slot_version(f, &b.slot()), ver);
        running = b.slot().kind;
        if round != 2 {
            // confirm (round 2 is left unconfirmed -> the next round's install is refused until rollback)
            mark_valid(f, l, &b)?;
            tr.prev = tr.confirmed;
            tr.confirmed = ver;
        } else {
            // simulate reboot without confirmation: rolls back
            let b2 = select_boot(f, l, &mut v)?;
            running = b2.slot().kind;
            ver = slot_version(f, &b2.slot());
        }
    }
    Ok(())
}

fn ota_sweep(torn: Torn) -> u64 {
    let (base, t, l) = setup(true);
    let _ = t;
    // baseline
    let mut f = base.clone();
    let mut tr = Track { prev: 1, confirmed: 1, inflight: 0 };
    scenario(&mut f, &l, &mut tr).unwrap();
    let total = f.steps_done() - base.steps_done();
    let start = base.steps_done();
    let mut n = 0;
    for k in 0..total {
        let mut f = base.clone();
        f.faults.cut_at = Some(start + k);
        f.faults.torn = torn;
        f.faults.seed = k;
        let mut tr = Track { prev: 1, confirmed: 1, inflight: 0 };
        let r = scenario(&mut f, &l, &mut tr);
        assert_eq!(r, Err(Error::PowerLoss), "cut {k} not reached");
        f.power_on();
        let mut v = ImgVerifier { rejected: 0 };
        let b = select_boot(&mut f, &l, &mut v).unwrap_or_else(|e| panic!("cut {k}/{total} {torn:?}: no bootable slot ({e:?})"));
        let got = slot_version(&mut f, &b.slot());
        let ok = got == tr.confirmed || got == tr.prev || got == tr.inflight || (got == 1 && b.state == BootState::Factory);
        assert!(ok, "cut {k}/{total} {torn:?}: booted v{got}, confirmed {} prev {} inflight {}", tr.confirmed, tr.prev, tr.inflight);
        // the booted image is intact by construction of the verifier; a second boot gives a decision that is also valid
        let b2 = select_boot(&mut f, &l, &mut v).unwrap();
        let got2 = slot_version(&mut f, &b2.slot());
        assert!(got2 <= got.max(tr.inflight) && got2 >= 1);
        if b.state == BootState::PendingVerify {
            assert_ne!(b2.slot().kind, b.slot().kind, "cut {k}: an unconfirmed image booted twice");
        }
        n += 1;
        OTA_CUTS.fetch_add(1, Ordering::Relaxed);
    }
    n
}

#[test]
fn ota_exhaustive_power_fail_clean() {
    let n = ota_sweep(Torn::Clean);
    println!("ota clean cut points: {n}");
    assert!(n > 3000);
}

#[test]
fn ota_exhaustive_power_fail_torn() {
    let n = ota_sweep(Torn::Random);
    println!("ota torn cut points: {n}");
    assert!(n > 3000);
}

#[test]
fn torn_state_word_is_never_booted() {
    let (mut f, _t, l) = setup(true);
    let mut v = ImgVerifier { rejected: 0 };
    install(&mut f, &l, 0, 2, SlotKind::Factory).unwrap();
    // corrupt the state word of the (valid-seq) record: 0 -> 0xFFFFFF00
    let off = 0xF000 + 24;
    f.erase(0xF000, 0x1000).unwrap();
    let rec = Record { seq: 1, state: 0xFFFF_FF00 }.encode();
    f.program(0xF000, &rec).unwrap();
    let _ = off;
    let b = select_boot(&mut f, &l, &mut v).unwrap();
    assert_eq!(b.slot().kind, SlotKind::Factory);
}
