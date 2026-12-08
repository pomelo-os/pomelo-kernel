mod common;
use common::*;
use h264_dec::{probe_sps, workspace_size, AnnexB, Decoder, Error};

fn stream(cfg: &Cfg, seed: u64, n: usize) -> (Vec<Vec<u8>>, Vec<Frame>) {
    let mut e = Enc::new(cfg.clone(), seed);
    let mut nals = vec![e.sps(), e.pps()];
    let mut rec = vec![];
    for i in 0..n {
        nals.extend(e.picture(i == 0, i != 0, 2));
        rec.push(e.recon().clone());
    }
    (nals, rec)
}

#[test]
fn annexb_avcc_and_crop_agree() {
    let cfg = Cfg { mbw: 3, mbh: 2, deblock: true, crop: [1, 2, 0, 3], ..Default::default() };
    let (nals, rec) = stream(&cfg, 5, 8);
    let info = probe_sps(&nals[0]).unwrap();
    assert_eq!((info.width, info.height), (48 - 2 - 4, 32 - 6));
    assert_eq!(info.crop, [2, 4, 0, 6]);
    assert_eq!(info.workspace_size(), workspace_size(3, 2, 3));
    // Annex B with 3 and 4 byte start codes
    let mut ab = vec![];
    for (i, n) in nals.iter().enumerate() {
        ab.extend_from_slice(if i % 2 == 0 { &[0, 0, 0, 1][..] } else { &[0, 0, 1][..] });
        ab.extend_from_slice(n);
    }
    assert_eq!(AnnexB::new(&ab).count(), nals.len());
    let mut ws = vec![0u8; info.workspace_size()];
    let mut outs: Vec<Vec<u8>> = vec![];
    {
        let mut d = Decoder::new(&mut ws);
        let mut buf = vec![0u8; 4096];
        d.decode_annexb(&ab, &mut |f| {
            let n = f.copy_i420(&mut buf).unwrap();
            outs.push(buf[..n].to_vec());
        })
        .unwrap();
        assert_eq!(d.stats.frames, 8);
    }
    assert_eq!(outs.len(), 8);
    // compare with cropped reference
    for (o, r) in outs.iter().zip(&rec) {
        let (w, h) = (info.width, info.height);
        let mut want = vec![];
        for y in 0..h {
            want.extend_from_slice(&r.y[y * 48 + 2..y * 48 + 2 + w]);
        }
        for pl in [&r.u, &r.v] {
            for y in 0..h / 2 {
                want.extend_from_slice(&pl[(y + 0) * 24 + 1..(y + 0) * 24 + 1 + w / 2]);
            }
        }
        assert_eq!(o, &want);
    }
    // AVCC: avcC record + length-prefixed samples (4 byte and 2 byte lengths)
    for lsz in [4usize, 2] {
        let sps = &nals[0];
        let pps = &nals[1];
        let mut cfgrec = vec![1, sps[1], sps[2], sps[3], 0xFC | (lsz as u8 - 1), 0xE1];
        cfgrec.extend_from_slice(&(sps.len() as u16).to_be_bytes());
        cfgrec.extend_from_slice(sps);
        cfgrec.push(1);
        cfgrec.extend_from_slice(&(pps.len() as u16).to_be_bytes());
        cfgrec.extend_from_slice(pps);
        let mut ws2 = vec![0u8; info.workspace_size()];
        let mut d = Decoder::new(&mut ws2);
        let mut count = 0;
        assert_eq!(d.decode_avcc_config(&cfgrec, &mut |_| {}).unwrap(), lsz);
        for n in &nals[2..] {
            let mut sample = vec![];
            sample.extend_from_slice(&(n.len() as u32).to_be_bytes()[4 - lsz..]);
            sample.extend_from_slice(n);
            d.decode_avcc_sample(&sample, lsz, &mut |_| count += 1).unwrap();
        }
        assert!(count > 0);
        // a length that overruns the sample is an error
        let bad = [0u8, 0, 0, 200, 1, 2, 3][..7].to_vec();
        assert_eq!(d.decode_avcc_sample(&bad, 4, &mut |_| {}), Err(Error::Truncated));
        assert!(d.decode_avcc_sample(&[0xFF, 0xFF, 0xFF, 0xFF, 1], 4, &mut |_| {}).is_err());
    }
}

#[test]
fn workspace_too_small_and_limits() {
    let cfg = Cfg { mbw: 4, mbh: 3, ..Default::default() };
    let (nals, _) = stream(&cfg, 9, 2);
    let mut ws = vec![0u8; workspace_size(4, 3, 3) - 1];
    let mut d = Decoder::new(&mut ws);
    d.decode_nal(&nals[0], &mut |_| {}).unwrap();
    d.decode_nal(&nals[1], &mut |_| {}).unwrap();
    assert_eq!(d.decode_nal(&nals[2], &mut |_| {}), Err(Error::WorkspaceTooSmall));
    // formula
    assert_eq!(workspace_size(120, 68, 4), 5 * 120 * 68 * 384 + 120 * 68 * 119);
    // oversized picture claims are rejected before any memory is touched
    let mut w = BitW::new();
    w.put(66, 8);
    w.put(0, 8);
    w.put(30, 8);
    w.ue(0);
    w.ue(0);
    w.ue(2);
    w.ue(1);
    w.put(0, 1);
    w.ue(1000);
    w.ue(1000);
    w.put(1, 1);
    w.put(1, 1);
    w.put(0, 1);
    w.put(0, 1);
    w.trailing();
    assert_eq!(probe_sps(&nal(3, 7, &w.b)).err(), Some(Error::TooLarge));
}

fn patched_sps(f: impl Fn(&mut BitW)) -> Vec<u8> {
    let mut w = BitW::new();
    f(&mut w);
    w.trailing();
    nal(3, 7, &w.b)
}

#[test]
fn unsupported_features_are_rejected_cleanly() {
    // interlaced SPS
    let s = patched_sps(|w| {
        w.put(66, 8);
        w.put(0, 8);
        w.put(30, 8);
        w.ue(0);
        w.ue(0);
        w.ue(2);
        w.ue(1);
        w.put(0, 1);
        w.ue(3);
        w.ue(3);
        w.put(0, 1); // frame_mbs_only_flag = 0
        w.put(0, 1);
        w.put(0, 1);
        w.put(0, 1);
    });
    assert!(matches!(probe_sps(&s), Err(Error::Unsupported(m)) if m.contains("interlace")));
    // gaps in frame_num
    let s = patched_sps(|w| {
        w.put(66, 8);
        w.put(0, 8);
        w.put(30, 8);
        w.ue(0);
        w.ue(0);
        w.ue(2);
        w.ue(1);
        w.put(1, 1);
        w.ue(3);
        w.ue(3);
        w.put(1, 1);
        w.put(1, 1);
        w.put(0, 1);
        w.put(0, 1);
    });
    assert!(matches!(probe_sps(&s), Err(Error::Unsupported(m)) if m.contains("gaps")));
    // High profile with 4:4:4
    let s = patched_sps(|w| {
        w.put(100, 8);
        w.put(0, 8);
        w.put(30, 8);
        w.ue(0);
        w.ue(3);
    });
    assert!(matches!(probe_sps(&s), Err(Error::Unsupported(_))));
    // PPS variants
    let cfg = Cfg::default();
    let e = Enc::new(cfg, 1);
    let sps = e.sps();
    let mk_pps = |cabac: bool, groups: u32, wp: bool| {
        let mut w = BitW::new();
        w.ue(0);
        w.ue(0);
        w.put(cabac as u32, 1);
        w.put(0, 1);
        w.ue(groups);
        w.ue(0);
        w.ue(0);
        w.put(wp as u32, 1);
        w.put(0, 2);
        w.se(0);
        w.se(0);
        w.se(0);
        w.put(1, 1);
        w.put(0, 1);
        w.put(0, 1);
        w.trailing();
        nal(3, 8, &w.b)
    };
    let mut ws = vec![0u8; workspace_size(4, 3, 3)];
    let mut d = Decoder::new(&mut ws);
    d.decode_nal(&sps, &mut |_| {}).unwrap();
    assert!(matches!(d.decode_nal(&mk_pps(true, 0, false), &mut |_| {}), Err(Error::Unsupported(m)) if m.contains("CABAC")));
    assert!(matches!(d.decode_nal(&mk_pps(false, 1, false), &mut |_| {}), Err(Error::Unsupported(m)) if m.contains("FMO")));
    assert!(matches!(d.decode_nal(&mk_pps(false, 0, true), &mut |_| {}), Err(Error::Unsupported(m)) if m.contains("weighted")));
    d.decode_nal(&mk_pps(false, 0, false), &mut |_| {}).unwrap();
    // B slice, SP slice, data partitioning, slice before any picture start
    let slice = |ty: u32, first: u32| {
        let mut w = BitW::new();
        w.ue(first);
        w.ue(ty);
        w.ue(0);
        w.put(0, 4);
        w.put(0, 8);
        nal(2, 1, &w.b)
    };
    assert!(matches!(d.decode_nal(&slice(1, 0), &mut |_| {}), Err(Error::Unsupported(m)) if m.contains("B slice")));
    assert!(matches!(d.decode_nal(&slice(3, 0), &mut |_| {}), Err(Error::Unsupported(m)) if m.contains("SP")));
    assert!(matches!(d.decode_nal(&nal(2, 2, &[0x80]), &mut |_| {}), Err(Error::Unsupported(m)) if m.contains("partition")));
    assert!(d.decode_nal(&slice(2, 5), &mut |_| {}).is_err());
    assert_eq!(d.decode_nal(&[], &mut |_| {}), Err(Error::Truncated));
    assert_eq!(d.decode_nal(&[0x80], &mut |_| {}), Err(Error::Invalid));
}

#[test]
fn lost_first_slice_and_aso_are_errors_not_garbage() {
    let cfg = Cfg { mbw: 4, mbh: 3, slices: true, ..Default::default() };
    for seed in 0..20 {
        let mut e = Enc::new(cfg.clone(), seed);
        let (sps, pps) = (e.sps(), e.pps());
        let nals = e.picture(true, false, 2);
        if nals.len() < 3 {
            continue;
        }
        let mut ws = vec![0u8; workspace_size(4, 3, 3)];
        let mut d = Decoder::new(&mut ws);
        d.decode_nal(&sps, &mut |_| {}).unwrap();
        d.decode_nal(&pps, &mut |_| {}).unwrap();
        // slices out of order (ASO)
        d.decode_nal(&nals[0], &mut |_| {}).unwrap();
        assert!(matches!(d.decode_nal(&nals[2], &mut |_| {}), Err(Error::Invalid)), "skipping a slice");
        let r = d.decode_nal(&nals[0], &mut |_| {});
        assert!(r.is_ok()); // a new picture starts; the partial one is dropped
        assert_eq!(d.stats.dropped_incomplete, 1);
        let r = d.decode_nal(&nals[0], &mut |_| {});
        assert!(r.is_ok());
        assert!(matches!(d.decode_nal(&nals[0], &mut |_| {}), Ok(())));
        break;
    }
}

#[test]
fn decoder_struct_size() {
    let n = std::mem::size_of::<Decoder>();
    println!("size_of::<h264_dec::Decoder>() = {n}");
    assert!(n < 2048);
}
