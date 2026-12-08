mod common;
use common::*;
use jpeg_dec::*;

fn dec(j: &[u8], fmt: PixelFormat) -> (Info, Vec<u8>) {
    let mut d = Decoder::new(j).expect("header");
    let i = d.info();
    let mut out = vec![0u8; i.width * i.height * fmt.bytes_per_pixel()];
    d.decode_to(fmt, &mut out).expect("decode");
    (i, out)
}

fn maxdiff(a: &[u8], b: &[u8]) -> i32 {
    a.iter().zip(b).map(|(&x, &y)| (x as i32 - y as i32).abs()).max().unwrap_or(0)
}

#[test]
fn matrix_vs_float_reference() {
    let sizes = [(1, 1), (7, 5), (16, 16), (33, 17), (64, 48), (100, 75), (17, 40)];
    let subs = [(1, 1), (2, 2), (2, 1), (1, 2)];
    let mut cases = 0;
    let mut worst = 0;
    let mut worst_psnr_q0 = 99.0f64;
    for &(w, h) in &sizes {
        let rgb = synth(w, h, (w * 1000 + h) as u64);
        for &sub in &subs {
            for gray in [false, true] {
                if gray && sub != (1, 1) {
                    continue;
                }
                for &restart in &[0usize, 1, 3] {
                    for huff in 0..3u8 {
                        for &q in &[0usize, 2, 6] {
                            let o = Opts { sub, gray, q, restart, huff, junk: q != 2 };
                            let e = encode(&rgb, w, h, &o);
                            let (i, out) = dec(&e.jpeg, PixelFormat::Rgb888);
                            assert_eq!((i.width, i.height, i.components), (w, h, if gray { 1 } else { 3 }));
                            let d = maxdiff(&out, &e.ref_rgb);
                            worst = worst.max(d);
                            assert!(d <= 3, "case {w}x{h} {sub:?} gray={gray} r={restart} huff={huff} q={q}: maxdiff {d}");
                            if q == 0 && sub == (1, 1) && !gray && w >= 16 {
                                worst_psnr_q0 = worst_psnr_q0.min(psnr(&out, &rgb));
                            }
                            // gray output = luma
                            let (_, g) = dec(&e.jpeg, PixelFormat::Gray8);
                            let dy = maxdiff(&g, &e.ref_y);
                            assert!(dy <= 1, "luma diff {dy}");
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    println!("matrix cases: {cases}, worst RGB888 diff vs float reference: {worst}, worst PSNR(q=0, 4:4:4) vs source: {worst_psnr_q0:.1} dB");
    assert!(worst_psnr_q0 > 38.0);
}

#[test]
fn rgb565_and_streaming_match_full_decode() {
    let (w, h) = (130, 67);
    let rgb = synth(w, h, 7);
    for sub in [(2, 2), (2, 1), (1, 1)] {
        let e = encode(&rgb, w, h, &Opts { sub, restart: 5, ..Default::default() });
        let (_, full888) = dec(&e.jpeg, PixelFormat::Rgb888);
        let (_, full565) = dec(&e.jpeg, PixelFormat::Rgb565);
        for i in 0..w * h {
            let v = full565[2 * i] as u16 | (full565[2 * i + 1] as u16) << 8;
            let (r, g, b) = (full888[3 * i] as u16, full888[3 * i + 1] as u16, full888[3 * i + 2] as u16);
            assert_eq!(v, (r & 0xF8) << 8 | (g & 0xFC) << 3 | b >> 3);
        }
        // streaming with the minimum row buffer
        let mut d = Decoder::new(&e.jpeg).unwrap();
        let mut buf = vec![0u8; d.row_buffer_len(PixelFormat::Rgb888)];
        assert_eq!(buf.len(), w * 3 * d.mcu_rows_height());
        let mut got = Vec::new();
        loop {
            let n = d.next_rows(PixelFormat::Rgb888, &mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n * w * 3]);
        }
        assert_eq!(got, full888);
        assert_eq!(d.next_rows(PixelFormat::Rgb888, &mut buf), Ok(0));
        // too-small buffer
        let mut d = Decoder::new(&e.jpeg).unwrap();
        assert_eq!(d.next_rows(PixelFormat::Rgb888, &mut buf[..10]), Err(Error::BufferTooSmall));
    }
}

#[test]
fn full_hd_with_small_row_buffer() {
    let (w, h) = (1920, 1080);
    let rgb = synth(w, h, 3);
    let e = encode(&rgb, w, h, &Opts { sub: (2, 2), q: 3, restart: 120, huff: 1, ..Default::default() });
    println!("1080p jpeg: {} bytes", e.jpeg.len());
    let mut d = Decoder::new(&e.jpeg).unwrap();
    let mut buf = vec![0u8; w * 16 * 2]; // RGB565 row buffer: 61440 bytes
    assert_eq!(d.row_buffer_len(PixelFormat::Rgb565), buf.len());
    let mut sum = 0u64;
    let mut rows = 0;
    loop {
        let n = d.next_rows(PixelFormat::Rgb565, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        rows += n;
        sum += buf[..n * w * 2].iter().map(|&b| b as u64).sum::<u64>();
    }
    assert_eq!(rows, h);
    // compare to the whole-image decode
    let (_, full) = dec(&e.jpeg, PixelFormat::Rgb565);
    assert_eq!(sum, full.iter().map(|&b| b as u64).sum::<u64>());
    let (_, f888) = dec(&e.jpeg, PixelFormat::Rgb888);
    let dmax = maxdiff(&f888, &e.ref_rgb);
    assert!(dmax <= 3, "{dmax}");
    println!("1080p max diff vs float reference: {dmax}, psnr vs source {:.1} dB", psnr(&f888, &rgb));
}

#[test]
fn idct_accuracy_vs_float() {
    let t = cos_tab();
    let mut rng = Rng(99);
    let mut worst = 0.0f64;
    let mut worst_i = 0i32;
    let n = 200_000;
    for case in 0..n {
        let mut c = [0i32; 64];
        let mut cf = [0f64; 64];
        let dens = 1 + rng.below(64);
        let mag = [8, 64, 300, 1024][case % 4] as i64;
        for _ in 0..dens {
            let k = rng.below(64);
            // DC larger, high-frequency coefficients smaller (like real data)
            let m = if k == 0 { mag * 4 } else { (mag / (1 + (k as i64 / 8))).max(1) };
            c[k] = (rng.next() as i64 % (2 * m + 1) - m) as i32;
        }
        for i in 0..64 {
            cf[i] = c[i] as f64;
        }
        let r = idct_f(&cf, &t);
        let mut out = [0u8; 64];
        jpeg_dec::idct(&c, &mut out, 8);
        for i in 0..64 {
            let want = (r[i] + 128.0).round().clamp(0.0, 255.0);
            let e = (out[i] as f64 - want).abs();
            if e > worst {
                worst = e;
            }
            worst_i = worst_i.max(e as i32);
        }
    }
    println!("IDCT: {n} random blocks, max |integer - float| = {worst} (levels)");
    assert!(worst <= 1.0);
    let _ = worst_i;
}

#[test]
fn idct_never_panics_on_extreme_input() {
    let mut rng = Rng(5);
    for _ in 0..100_000 {
        let mut c = [0i32; 64];
        for v in c.iter_mut() {
            *v = match rng.below(3) {
                0 => 32767,
                1 => -32768,
                _ => rng.next() as i32 >> 16,
            };
        }
        let mut out = [0u8; 64];
        jpeg_dec::idct(&c, &mut out, 8);
    }
}

fn find(j: &[u8], m: u8) -> usize {
    (0..j.len() - 1).find(|&i| j[i] == 0xFF && j[i + 1] == m).unwrap()
}

#[test]
fn rejects() {
    let rgb = synth(32, 32, 1);
    let e = encode(&rgb, 32, 32, &Opts::default());
    let mut p = e.jpeg.clone();
    let i = find(&p, 0xC0);
    p[i + 1] = 0xC2;
    assert_eq!(Decoder::new(&p).err(), Some(Error::Progressive));
    p[i + 1] = 0xC9;
    assert_eq!(Decoder::new(&p).err(), Some(Error::Arithmetic));
    p[i + 1] = 0xC3;
    assert_eq!(Decoder::new(&p).err(), Some(Error::Unsupported));
    let mut p = e.jpeg.clone();
    p[i + 4] = 12; // precision
    assert_eq!(Decoder::new(&p).err(), Some(Error::Unsupported));
    let mut p = e.jpeg.clone();
    p[i + 5] = 0;
    p[i + 6] = 0; // height 0
    assert_eq!(Decoder::new(&p).err(), Some(Error::BadDimensions));
    let mut p = e.jpeg.clone();
    p[i + 5] = 0xFF;
    p[i + 6] = 0xFF; // height 65535
    assert_eq!(Decoder::new(&p).err(), Some(Error::BadDimensions));
    let mut p = e.jpeg.clone();
    p[i + 9] = 4; // 4 components
    assert!(Decoder::new(&p).is_err());
    assert_eq!(Decoder::new(&[]).err(), Some(Error::NotJpeg));
    assert_eq!(Decoder::new(&[0xFF, 0xD8]).err(), Some(Error::Truncated));
    assert_eq!(Decoder::new(b"GIF89a....").err(), Some(Error::NotJpeg));
    // missing Huffman table
    let mut p = e.jpeg.clone();
    let i = find(&p, 0xC4);
    p[i + 1] = 0xFE; // turns DHT into a comment: tables missing
    assert_eq!(Decoder::new(&p).err(), Some(Error::MissingTable));
    // a truncated entropy stream is an error, not garbage
    let cut = &e.jpeg[..e.jpeg.len() / 2];
    let mut d = Decoder::new(cut).unwrap();
    let mut out = vec![0u8; 32 * 32 * 3];
    assert!(d.decode_to(PixelFormat::Rgb888, &mut out).is_err());
    // poisoned decoder keeps returning the error
    assert!(d.next_rows(PixelFormat::Rgb888, &mut out).is_err());
}

#[test]
fn sof_larger_than_data_stops_early() {
    // claims 16384x16384 but has no entropy data at all
    let rgb = synth(16, 16, 1);
    let e = encode(&rgb, 16, 16, &Opts::default());
    let mut p = e.jpeg.clone();
    let i = find(&p, 0xC0);
    p[i + 5..i + 9].copy_from_slice(&[0x40, 0x00, 0x40, 0x00]);
    let sos = find(&p, 0xDA);
    p.truncate(sos + 14);
    let mut d = Decoder::new(&p).unwrap();
    let mut buf = vec![0u8; d.row_buffer_len(PixelFormat::Rgb888)];
    assert!(d.next_rows(PixelFormat::Rgb888, &mut buf).is_err());
}

/// Decode real-world JPEG files if present on this host (not part of the repo); prints a checksum.
#[test]
fn real_files_if_present() {
    let dir = "/home/pake/.vscode-server/extensions/anthropic.claude-code-2.1.335-linux-x64/resources";
    for f in ["AcceptMode.jpg", "PlanMode.jpg", "HighlightText.jpg"] {
        let Ok(data) = std::fs::read(format!("{dir}/{f}")) else { continue };
        let (i, out) = dec(&data, PixelFormat::Rgb888);
        let mean = out.iter().map(|&b| b as u64).sum::<u64>() as f64 / out.len() as f64;
        println!("{f}: {}x{} comps={} sampling={:?} mean={mean:.1}", i.width, i.height, i.components, i.luma_sampling);
        if let Ok(p) = std::env::var("JPEG_DUMP_DIR") {
            let mut ppm = format!("P6\n{} {}\n255\n", i.width, i.height).into_bytes();
            ppm.extend_from_slice(&out);
            std::fs::write(format!("{p}/{f}.ppm"), ppm).unwrap();
        }
        assert!(mean > 5.0 && mean < 250.0);
    }
}
