//! Hostile-input sweeps run on the emulated RV32 (32-bit usize, overflow checks on): every parser must return, never panic.
use super::T;
use alloc::vec::Vec;

pub struct Rng(pub u32);
impl Rng {
    pub fn next(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x
    }
    /// byte biased toward values that stress length/size fields
    pub fn byte(&mut self) -> u8 {
        let r = self.next();
        match r & 7 {
            0 => 0x00,
            1 => 0xff,
            2 => 0x7f,
            3 => 0x80,
            _ => (r >> 8) as u8,
        }
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

pub fn add(v: &mut Vec<T>) {
    v.push(("fuzz_bt_hci_h4_stream", || {
        use bt_hci::h4::*;
        let mut r = Rng(1);
        for dir in [Direction::FromController, Direction::FromHost] {
            let mut a = Reassembler::new(dir);
            let mut out = Vec::new();
            for _ in 0..400 {
                let n = (r.next() % 64) as usize;
                a.push(&r.bytes(n), &mut out);
                out.clear();
                assert!(a.pending() < 70_000);
            }
        }
    }));
    v.push(("fuzz_bt_hci_event_and_hcd", || {
        let mut r = Rng(2);
        for _ in 0..1500 {
            let n = (r.next() % 40) as usize;
            let b = r.bytes(n);
            let _ = bt_hci::event::Event::parse(&b);
            let _ = bt_hci::event::LocalVersion::parse(&b);
            let _ = bt_hci::event::parse_bd_addr(&b);
            let _ = bt_hci::hcd::validate(&b);
            for rec in bt_hci::hcd::records(&b) {
                let _ = rec;
            }
        }
    }));
    v.push(("fuzz_wifi_sdpcm_cdc_bdc", || {
        use wifi_fullmac::sdpcm::*;
        let mut r = Rng(3);
        for _ in 0..3000 {
            let n = (r.next() % 48) as usize;
            let b = r.bytes(n);
            let _ = hw_len(&b);
            let _ = parse_hdr(&b);
            let _ = parse_cdc(&b);
            let _ = parse_bdc(&b);
        }
    }));
    v.push(("fuzz_wifi_event_escan", || {
        use wifi_fullmac::{escan, event};
        let mut r = Rng(4);
        for i in 0..2500 {
            let n = (r.next() % 220) as usize;
            let mut b = r.bytes(n);
            if i % 2 == 0 && b.len() > 14 {
                b[12] = 0x88; // ETH_P_BRCM
                b[13] = 0x6c;
            }
            let _ = event::parse(&b);
            let _ = escan::parse_result(&b);
            let _ = escan::parse_bss(&b);
            let _ = escan::parse_request(&b);
        }
    }));
    v.push(("wifi_event_datalen_u32max", || {
        use wifi_fullmac::event;
        let mut f = event::build(0, 0, 0, 0, [0; 6], &[1, 2, 3]);
        // msg datalen field (big endian) at 14 + BRCM_HDR(10) + 20
        let at = f.len() - 3 - 48 + 20;
        f[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(event::parse(&f).is_err());
    }));
    v.push(("fuzz_nmea", || {
        let mut r = Rng(5);
        let mut rx = nmea::Receiver::default();
        for _ in 0..3000 {
            let n = (r.next() % 90) as usize;
            let mut b = r.bytes(n);
            // make many look like sentences
            if r.next() % 2 == 0 && b.len() > 8 {
                b[0] = b'$';
                b[1] = b'G';
                b[2] = b'P';
                let kinds: [&[u8]; 6] = [b"GGA", b"RMC", b"GSA", b"GSV", b"VTG", b"GLL"];
                b[3..6].copy_from_slice(kinds[(r.next() % 6) as usize]);
                b[6] = b',';
            }
            let _ = nmea::parse(&b);
            let _ = nmea::verify(&b);
            rx.feed(&b);
            rx.feed(b"\r\n");
        }
        let _ = rx.render(Some(u64::MAX));
        let _ = nmea::udeg(i32::MIN);
        let _ = nmea::milli(i64::MIN);
    }));
    v.push(("fuzz_emmc_ext_csd_cid_csd", || {
        let mut r = Rng(6);
        let mut ok = 0;
        for _ in 0..1500 {
            let mut b = [0u8; 512];
            for x in b.iter_mut() {
                *x = r.byte();
            }
            b[192] = 8;
            b[196] = 0x03;
            b[168] = (r.next() % 129) as u8;
            b[183] = 0;
            b[185] = 0;
            b[156] = 0;
            b[61] = 0;
            if let Ok(e) = emmc_proto::ExtCsd::parse(&b) {
                ok += 1;
                let _ = (e.user_sectors(), e.boot_bytes(), e.rpmb_bytes(), e.erase_group_sectors());
                for i in 0..5 {
                    let _ = e.gp_bytes(i);
                }
            }
            let resp = [r.next(), r.next(), r.next(), r.next()];
            let _ = emmc_proto::Cid::parse(&resp).product_name();
            if let Ok(c) = emmc_proto::Csd::parse(&resp) {
                let _ = (c.sectors(), c.needs_ext_csd_capacity());
            }
        }
        assert!(ok > 0);
    }));
    v.push(("fuzz_sd_regs", || {
        use sd_proto::regs::*;
        let mut r = Rng(7);
        for _ in 0..2500 {
            let resp = [r.next(), r.next(), r.next(), r.next()];
            let _ = Cid::parse(&resp);
            if let Ok(c) = Csd::parse(&resp) {
                let _ = c.bytes();
            }
            let n = [8usize, 64, 64, 20][(r.next() % 4) as usize];
            let b = r.bytes(n);
            let _ = Scr::parse(&b);
            let _ = SdStatus::parse(&b);
            let _ = sd_proto::switch::SwitchStatus::parse(&b);
            let _ = tran_speed_hz(b[0]);
        }
    }));
    v.push(("fuzz_touch_goodix_ft5x06", || {
        let mut r = Rng(8);
        for _ in 0..3000 {
            let n = (r.next() % 60) as usize;
            let b = r.bytes(n);
            let _ = touch_proto::goodix::parse_points(&b, (r.next() % 12) as usize);
            let _ = touch_proto::goodix::parse_points(&b, usize::MAX);
            let _ = touch_proto::goodix::parse_product_id(&b);
            let _ = touch_proto::ft5x06::parse_block(&b, (r.next() % 12) as u8);
            let _ = touch_proto::ft5x06::parse_rpi_shm(&b);
        }
    }));
    v.push(("fuzz_ir_decoder_extreme_durations", || {
        use ir_decode::{decode::Decoder, encode};
        let frames: Vec<Vec<u32>> = alloc::vec![
            encode::nec(0x12, 0x34),
            encode::nec_ext(0x1234, 0x56),
            encode::nec32(0xdeadbeef),
            encode::sony(12, 0x1f, 0x7f).unwrap(),
            encode::sony(15, 0x7f, 0x01).unwrap(),
            encode::sony(20, 0x1fff, 0x55).unwrap(),
            encode::rc5(0x1f, 0x3f, true).unwrap(),
            encode::rc6_mode0(0x12, 0x34, false),
            encode::nec_repeat(),
        ];
        for f in &frames {
            for pos in 0..f.len() {
                for big in [u32::MAX, u32::MAX - 100, u32::MAX / 2, 0x8000_0000, 100_000, 0] {
                    let mut d = Decoder::new();
                    for (i, &x) in f.iter().enumerate() {
                        let x = if i == pos { big } else { x };
                        let _ = d.feed(i % 2 == 0, x);
                    }
                    let _ = d.timeout(u32::MAX);
                    let _ = d.timeout(0);
                }
            }
        }
    }));
    v.push(("fuzz_squashfs_decompressors", || {
        let mut r = Rng(9);
        for i in 0..800 {
            let n = (r.next() % 80) as usize;
            let b = r.bytes(n);
            let lim = [0usize, 16, 4096, 1 << 20][i % 4];
            let mut o = Vec::new();
            let _ = squashfs_ro::lz4::decompress(&b, lim, &mut o);
            o.clear();
            let _ = squashfs_ro::inflate::zlib_decompress(&b, lim, &mut o);
            o.clear();
            let _ = squashfs_ro::xz::decompress(&b, lim, &mut o);
            o.clear();
            let _ = squashfs_ro::zstd::decompress(&b, lim, &mut o);
        }
        // limit = usize::MAX must not overflow `out.len() + n`
        let mut o = Vec::new();
        let _ = squashfs_ro::lz4::decompress(&[0xf0, 0xff, 0xff, 0x01], usize::MAX, &mut o);
        let _ = squashfs_ro::lz4::decompress(&[0x0f, 0, 0, 1, 0x10, 0x01, 0, 0xff], usize::MAX, &mut o);
    }));
    v.push(("fuzz_netlimit_time_wrap", || {
        let mut r = Rng(10);
        let mut b = netlimit::bucket::TokenBucket::new(1000, 10);
        for _ in 0..2000 {
            let now = if r.next() % 3 == 0 { u64::MAX - (r.next() % 100) as u64 } else { ((r.next() as u64) << 32) | r.next() as u64 };
            let _ = b.allow(now);
        }
    }));
    v.push(("touch_affine_apply_extremes_i128", || {
        use touch_proto::transform::*;
        let a = Affine { a: i64::MAX, b: i64::MIN, c: i64::MAX, d: i64::MIN, e: i64::MAX, f: i64::MIN, div: -1 };
        let _ = a.apply(i64::MAX, i64::MIN);
        let a = Affine { div: i64::MIN, ..a };
        let _ = a.apply(i64::MIN, i64::MIN);
        let mut t = Transform::new(u32::MAX, u32::MAX);
        t.out_w = u32::MAX;
        t.out_h = u32::MAX;
        t.cal = Some(Affine::IDENTITY);
        t.swap_xy = true;
        t.invert_x = true;
        let _ = t.apply(u16::MAX, u16::MAX);
        let _ = t.out_max();
    }));
    v.push(("touch_affine_from_3points_extremes", || {
        use touch_proto::transform::*;
        let big = 1i64 << 40;
        let _ = Affine::from_3points([(0, 0), (big, 0), (0, big)], [(0, 0), (big, 0), (0, big)]);
    }));
    v.push(("touch_affine_parse_extremes", || {
        use touch_proto::transform::*;
        let _ = Affine::parse("9223372036854775807:-9223372036854775808:1:0:1:0:-1");
    }));
}
