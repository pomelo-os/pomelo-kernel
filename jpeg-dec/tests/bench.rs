//! Host throughput of jpeg-dec on synthetic images (NOT camera content).  BENCH_OUT=dir also writes the files for the rv32 harness.
mod common;
use common::*;
use jpeg_dec::*;
use std::time::Instant;

#[test]
fn host_speed() {
    for (w, h, q) in [(320usize, 240usize, 3usize), (640, 480, 3), (1920, 1080, 3)] {
        let rgb = synth(w, h, 11);
        let e = encode(&rgb, w, h, &Opts { sub: (2, 2), q, huff: 0, junk: true, ..Default::default() });
        let mut row = vec![0u8; w * 16 * 2];
        let reps = if w == 1920 { 5 } else { 30 };
        let t = Instant::now();
        for _ in 0..reps {
            let mut d = Decoder::new(&e.jpeg).unwrap();
            while d.next_rows(PixelFormat::Rgb565, &mut row).unwrap() != 0 {}
        }
        let dt = t.elapsed().as_secs_f64() / reps as f64;
        println!("JPEG host {w}x{h} 4:2:0 RGB565: {:.2} ms/frame = {:.0} fps, {:.1} ns/pixel, file {} bytes", dt * 1e3, 1.0 / dt, dt * 1e9 / (w * h) as f64, e.jpeg.len());
        if let Ok(dir) = std::env::var("BENCH_OUT") {
            std::fs::write(format!("{dir}/jpeg_{w}x{h}.jpg"), &e.jpeg).unwrap();
        }
    }
}
