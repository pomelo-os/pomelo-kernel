// SPDX-License-Identifier: GPL-2.0-only
use nor_core::{Error, NorFlash};
use pomelo_stor::pfs::{Config, Pfs};
use pomelo_stor::ramnor::RamNor;

#[test]
fn semantics_and_cut() {
    let mut f = RamNor::new(vec![0u8; 64 * 1024], 4096);
    f.blank();
    f.program(10, &[0xF0]).unwrap();
    f.program(10, &[0x3C]).unwrap();
    let mut b = [0u8; 1];
    f.read(10, &mut b).unwrap();
    assert_eq!(b[0], 0x30, "program only clears bits");
    f.erase(0, 4096).unwrap();
    f.read(10, &mut b).unwrap();
    assert_eq!(b[0], 0xFF);
    assert_eq!(f.erase_counts()[0], 1);
    assert_eq!(f.erase(1, 4096), Err(Error::Unaligned));
    assert!(f.program(65535, &[0, 0]).is_err());
    f.cut_at = Some(f.steps + 3);
    assert_eq!(f.program(100, &[0, 0, 0, 0, 0]), Err(Error::PowerLoss));
    let mut b = [0u8; 5];
    assert_eq!(f.read(100, &mut b), Err(Error::PowerLoss), "dead until power_on");
    f.power_on();
    f.read(100, &mut b).unwrap();
    assert_eq!(b, [0, 0, 0, 0xFF, 0xFF], "exactly the steps before the cut happened");
}

#[test]
fn pfs_power_cuts_on_ramnor() {
    let cfg = Config { base: 0, sectors: 16, max_files: 8, max_extents: 256, page: 256 };
    let mut survived = 0;
    for cut in (50..30_000u64).step_by(331) {
        let mut f = RamNor::new(vec![0u8; 16 * 4096], 4096);
        f.blank();
        f.torn = cut % 2 == 0;
        f.cut_at = Some(cut);
        let mut fs = Pfs::mount(f, cfg).unwrap();
        let id = fs.create(b"a", 0, 0, 0o644);
        let mut expect = 0usize;
        if let Ok(id) = id {
            for i in 0..200u32 {
                match fs.write(id, expect as u32, &[i as u8; 100]) {
                    Ok(100) => expect += 100,
                    _ => break,
                }
            }
        }
        let mut f = fs.into_flash();
        f.power_on();
        let mut fs = Pfs::mount(f, cfg).expect("remount");
        let size = fs.lookup(b"a").map_or(0, |i| i.size as usize);
        assert!(size == expect || size == expect + 100 || (id.is_err() && size == 0), "cut {cut}: size {size}, acknowledged {expect}");
        assert_eq!(fs.audit().unwrap().1, 0);
        survived += 1;
    }
    assert!(survived > 80);
}
