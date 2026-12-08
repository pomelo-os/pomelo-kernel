// SPDX-License-Identifier: GPL-2.0-only
use emmc_proto::mock::{MockCard, MockConfig, MockHost};
use emmc_proto::InitConfig;
use pomelo_stor::blk::{BlkError, BlkKind, BlockDev};
use pomelo_stor::emmc::EmmcBlk;

#[test]
fn emmc_block_device_over_the_protocol_mock() {
    let h = MockHost::new(MockCard::new(MockConfig::emmc51(1 << 16)), MockHost::full_caps());
    let mut d = EmmcBlk::init(h, &InitConfig::default()).unwrap();
    let i = d.info();
    assert_eq!((i.sector_size, i.sectors, i.kind), (512, 1 << 16, BlkKind::Emmc));
    let w: Vec<u8> = (0..512 * 9).map(|i| (i * 13) as u8).collect();
    d.write(100, &w).unwrap();
    let mut r = vec![0u8; w.len()];
    d.read(100, &mut r).unwrap();
    assert_eq!(r, w);
    assert_eq!(d.write(1 << 16, &w[..512]), Err(BlkError::OutOfRange));
    assert_eq!(d.read(0, &mut [0u8; 7]), Err(BlkError::Unaligned));
    d.flush().unwrap();
    d.set_wp(true);
    assert_eq!(d.write(0, &w[..512]), Err(BlkError::WriteProtected));
    assert_eq!(d.retries, 0);
}
