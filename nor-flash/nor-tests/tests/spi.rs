use nor_core::{Error, NorFlash};
use nor_sim::*;
use spi_nor::*;

fn mk(cfg: SimConfig, o: Options) -> SpiNor<SimNor> {
    SpiNor::probe(SimNor::new(cfg), o).expect("probe")
}

#[test]
fn probe_sfdp_basic() {
    let mut f = mk(SimConfig::w25q(1 << 22), Options::default());
    assert_eq!(f.id, JedecId { mfr: 0xEF, typ: 0x40, cap: 22 });
    assert_eq!(f.params.source, Source::Sfdp);
    assert_eq!(f.params.capacity, 1 << 22);
    assert_eq!(f.params.page_size, 256);
    let sizes: Vec<u32> = f.params.erase.iter().flatten().map(|e| e.size).collect();
    assert_eq!(sizes, vec![4096, 32768, 65536]);
    assert_eq!(f.params.qe, Qe::Sr2Bit1Wrsr);
    assert!(f.params.suspend.is_some() && f.params.deep_pd.is_some());
    assert_eq!(f.addr_bytes(), 3);
    assert_eq!(f.read_kind(), ReadKind::Fast);
    let _ = f.sr1().unwrap();
}

#[test]
fn program_erase_roundtrip_and_semantics() {
    let mut f = mk(SimConfig::w25q(1 << 20), Options::default());
    let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
    f.program(250, &data).unwrap(); // crosses pages
    let mut back = vec![0; 1000];
    f.read(250, &mut back).unwrap();
    assert_eq!(back, data);
    // second program ANDs
    f.program(250, &vec![0x0F; 10]).unwrap();
    let mut b = [0u8; 10];
    f.read(250, &mut b).unwrap();
    for i in 0..10 {
        assert_eq!(b[i], data[i] & 0x0F);
    }
    // erase 4K sector
    f.erase(0, 4096).unwrap();
    let mut e = vec![0; 4096];
    f.read(0, &mut e).unwrap();
    assert!(e.iter().all(|&x| x == 0xFF));
    // erase planner uses 64K + 4K blocks
    f.bus().mem_mut();
    f.erase(0, 65536 + 8192).unwrap();
    let st = f.bus().stats().clone();
    assert!(st.sector_erases >= 3);
    // misaligned / out of range
    assert_eq!(f.erase(1, 4096), Err(Error::Unaligned));
    assert_eq!(f.erase(0, 100), Err(Error::Unaligned));
    assert_eq!(f.erase(1 << 20, 4096), Err(Error::OutOfBounds));
    assert_eq!(f.program((1 << 20) - 1, &[0, 0]), Err(Error::OutOfBounds));
    assert_eq!(f.program(u32::MAX, &[0, 0]), Err(Error::OutOfBounds));
    let mut one = [0u8; 4];
    assert_eq!(f.read((1 << 20) - 3, &mut one), Err(Error::OutOfBounds));
}

#[test]
fn quad_and_dual_reads() {
    for k in [ReadKind::Dual112, ReadKind::Dual122, ReadKind::Quad114, ReadKind::Quad144] {
        let mut o = Options::default();
        o.max_read = k;
        let mut f = mk(SimConfig::w25q(1 << 20), o);
        assert_eq!(f.read_kind(), k);
        f.program(4096, b"hello nor").unwrap();
        let mut b = [0u8; 9];
        f.read(4096, &mut b).unwrap();
        assert_eq!(&b, b"hello nor");
    }
    // Macronix style: QE in SR1 bit 6
    let mut o = Options::default();
    o.max_read = ReadKind::Quad144;
    let f = mk(SimConfig::mx25l(1 << 20), o);
    assert_eq!(f.read_kind(), ReadKind::Quad144);
    // quad program
    let mut o = Options::default();
    o.max_read = ReadKind::Quad144;
    o.quad_program = true;
    let mut f = mk(SimConfig::w25q(1 << 20), o);
    f.program(0, &[1, 2, 3]).unwrap();
}

#[test]
fn four_byte_mode_and_big_chip() {
    let mut f = mk(SimConfig::w25q(1 << 25), Options::default());
    assert_eq!(f.addr_bytes(), 4);
    let a = (1u32 << 25) - 4096 - 16;
    f.program(a, b"beyond 16MiB....").unwrap();
    let mut b = [0u8; 16];
    f.read(a, &mut b).unwrap();
    assert_eq!(&b, b"beyond 16MiB....");
    let sim = f.release();
    assert!(!sim.four_byte_mode());
}

#[test]
fn protection() {
    let mut f = mk(SimConfig::w25q(1 << 20), Options::default());
    // BP=3 top 1/16 = 64K: [0xF0000, 0x100000)
    f.set_bp(3, false).unwrap();
    assert_eq!(f.protected_range().unwrap(), Some((0xF0000, 0x100000)));
    assert_eq!(f.program(0xF0000, &[0]), Err(Error::WriteProtected));
    assert_eq!(f.erase(0xF0000, 4096), Err(Error::WriteProtected));
    assert_eq!(f.erase(0xEF000, 8192), Err(Error::WriteProtected));
    f.program(0xEFFFF, &[0]).unwrap();
    f.set_bp(3, true).unwrap(); // bottom
    assert_eq!(f.protected_range().unwrap(), Some((0, 0x10000)));
    f.program(0xF0000, &[0x55]).unwrap();
    assert_eq!(f.program(0, &[0]), Err(Error::WriteProtected));
    f.unprotect().unwrap();
    f.program(0, &[0x11]).unwrap();
    // software protection
    f.sw_protect(0x2000, 0x1000).unwrap();
    assert_eq!(f.program(0x2FFF, &[0]), Err(Error::WriteProtected));
    assert_eq!(f.erase(0x2000, 4096), Err(Error::WriteProtected));
    f.program(0x3000, &[0]).unwrap();
    f.sw_unprotect_all();
    f.erase(0x2000, 4096).unwrap();
    // BP=7 = everything; chip erase refused
    f.set_bp(7, false).unwrap();
    assert_eq!(f.chip_erase(), Err(Error::WriteProtected));
    // macronix 4-bit
    let mut g = mk(SimConfig::mx25l(1 << 20), Options::default());
    g.set_bp(15, false).unwrap();
    assert_eq!(g.protected_range().unwrap(), Some((0, 1 << 20)));
    assert_eq!(g.set_bp(16, false), Err(Error::InvalidArg));
}

#[test]
fn timeout_stuck_busy_and_chip_erase() {
    let mut f = mk(SimConfig::w25q(1 << 20), Options::default());
    f.chip_erase().unwrap();
    assert_eq!(f.bus().stats().chip_erases, 1);
    let n = f.bus().write_cmds();
    f.bus().faults.stuck_busy_at_op = Some(n + 2); // erase's WREN doesn't count; erase cmd is n+1; program n+2
    f.erase(0, 4096).unwrap();
    assert_eq!(f.program(0, &[0]), Err(Error::Timeout));
    assert_eq!(f.erase(4096, 4096), Err(Error::Timeout));
}

#[test]
fn failed_program_erase_detected_by_verify() {
    let mut f = mk(SimConfig::w25q(1 << 20), Options::default());
    let n = f.bus().stats().program_ops;
    f.bus().faults.fail_program = Some(n + 1);
    assert_eq!(f.program(0, &[0u8; 8]), Err(Error::Verify));
    f.program(0, &[0u8; 8]).unwrap();
    f.program(0x2000, &[0u8; 8]).unwrap();
    let n = f.bus().stats().erase_ops;
    f.bus().faults.fail_erase = Some(n + 1);
    assert_eq!(f.erase(0x2000, 4096), Err(Error::EraseFail));
    f.erase(0x2000, 4096).unwrap();
    // flag-status chip reports
    let mut c = SimConfig::w25q(1 << 20);
    c.flag_status = true;
    let mut f = mk(c, Options { verify: false, ..Options::default() });
    let n = f.bus().stats().program_ops;
    f.bus().faults.fail_program = Some(n + 1);
    assert_eq!(f.program(0, &[0u8; 8]), Err(Error::ProgramFail));
}

#[test]
fn suspend_resume_and_deep_power_down() {
    let mut f = mk(SimConfig::w25q(1 << 20), Options::default());
    f.program(0x10000, b"keep").unwrap();
    f.erase_begin(0).unwrap();
    let mut b = [0u8; 4];
    assert_eq!(f.read(0x10000, &mut b), Err(Error::Busy));
    f.bus().delay_us(5_000);
    f.suspend().unwrap();
    assert!(f.is_suspended());
    f.read(0x10000, &mut b).unwrap();
    assert_eq!(&b, b"keep");
    assert_eq!(f.read(0, &mut b), Err(Error::Busy));
    assert_eq!(f.program(0x20000, &[1]), Err(Error::Busy));
    f.resume().unwrap();
    let mut done = false;
    for _ in 0..100 {
        if f.erase_poll(2_000).unwrap() {
            done = true;
            break;
        }
    }
    assert!(done);
    f.deep_power_down().unwrap();
    assert_eq!(f.read(0, &mut b), Err(Error::Asleep));
    assert_eq!(f.program(0, &[0]), Err(Error::Asleep));
    f.wake().unwrap();
    f.read(0x10000, &mut b).unwrap();
}

#[test]
fn table_fallback_and_unknown() {
    let mut c = SimConfig::w25q(1 << 21);
    c.sfdp = SfdpMode::None;
    let f = mk(c.clone(), Options::default());
    assert_eq!(f.params.source, Source::Table);
    assert_eq!(f.params.capacity, 1 << 21);
    c.jedec = [0x01, 0x02, 21]; // unknown vendor
    assert!(SpiNor::probe(SimNor::new(c.clone()), Options::default()).is_err());
    let f = SpiNor::probe(SimNor::new(c), Options { allow_unknown: true, ..Options::default() }).unwrap();
    assert_eq!(f.params.source, Source::Generic);
    let mut c = SimConfig::w25q(1 << 20);
    c.jedec = [0xFF, 0xFF, 0xFF];
    assert_eq!(SpiNor::probe(SimNor::new(c), Options::default()).err(), Some(Error::NoDevice));
}

#[test]
fn sim_semantics() {
    let mut s = SimNor::new(SimConfig::small(1 << 16, 4096, 256));
    s.program(0, &[0xF0]).unwrap();
    s.program(0, &[0x3C]).unwrap();
    let mut b = [0u8];
    s.read(0, &mut b).unwrap();
    assert_eq!(b[0], 0x30);
    s.erase(0, 4096).unwrap();
    assert_eq!(s.erase_count(0), 1);
    assert!(s.stats().elapsed_us >= 45_000);
    // page wrap via raw command
    let mut bus = SimNor::new(SimConfig::w25q(1 << 16));
    bus.exec(Op::cmd(0x06)).unwrap();
    let mut op = Op::cmd(0x02);
    op.addr = Some(Addr { value: 250, bytes: 3 });
    let d: Vec<u8> = (0..16).collect();
    op.data = Data::Out(&d);
    bus.exec(op).unwrap();
    assert_eq!(bus.mem()[250], 0);
    assert_eq!(bus.mem()[255], 5);
    assert_eq!(bus.mem()[0], 6); // wrapped to page start
    assert_eq!(bus.mem()[9], 15);
    assert_eq!(bus.mem()[256], 0xFF);
}

#[test]
fn power_cut_and_torn() {
    let mut s = SimNor::new(SimConfig::small(1 << 14, 1024, 256));
    s.faults.cut_at = Some(3);
    s.faults.torn = Torn::Random;
    assert_eq!(s.program(0, &[0u8; 8]), Err(Error::PowerLoss));
    assert_eq!(s.mem()[0], 0);
    assert_eq!(s.mem()[2], 0);
    assert_eq!(s.mem()[4], 0xFF);
    let mut b = [0u8];
    assert_eq!(s.read(0, &mut b), Err(Error::PowerLoss));
    s.power_on();
    s.read(0, &mut b).unwrap();
    // erase cut
    let mut s = SimNor::new(SimConfig::small(1 << 14, 1024, 256));
    s.program(0, &[0u8; 1024]).unwrap();
    let st = s.steps_done();
    s.faults.cut_at = Some(st + 4);
    assert_eq!(s.erase(0, 1024), Err(Error::PowerLoss));
    assert!(s.mem()[..256].iter().all(|&x| x == 0xFF));
    assert!(s.mem()[1000] == 0x00);
}
