//! LZVN / LZFSE (bvx1, bvxn) / LZMA (xz, LZMA alone) decoders.  Vectors from ../pomelo/tools/mklzvectors.py:
//! the LZVN/LZFSE ones come from OUR OWN naive encoder (tools/lzcodec.py: no independent encoder exists on the
//! host), the LZMA ones from Python's lzma module and the xz tool (independent implementations).
use hfsplus_ro::{lzfse, lzma, lzvn, Error};
use std::path::PathBuf;
use std::sync::Once;

static GEN: Once = Once::new();
fn dir() -> PathBuf {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/lzvectors");
    GEN.call_once(|| {
        let tool = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../pomelo/tools/mklzvectors.py");
        let st = std::process::Command::new("python3").arg("-I").arg(&tool).arg(&d).status().expect("python3");
        assert!(st.success(), "vector generator failed");
    });
    d
}

const NAMES: &[&str] = &["empty", "one", "short", "xs100", "run", "text", "random", "far", "mixed", "longlit", "zeros", "matchy"];

fn files(suffix_ok: impl Fn(&str) -> bool) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let d = dir();
    let mut v = Vec::new();
    for n in NAMES {
        let plain = std::fs::read(d.join(format!("{n}.plain"))).unwrap();
        for e in std::fs::read_dir(&d).unwrap() {
            let name = e.unwrap().file_name().into_string().unwrap();
            if name.starts_with(&format!("{n}.")) && !name.ends_with(".plain") && suffix_ok(&name) {
                v.push((name.clone(), std::fs::read(d.join(&name)).unwrap(), plain.clone()));
            }
        }
    }
    v
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn iters() -> usize {
    std::env::var("FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(500)
}

#[test]
fn lzvn_vectors() {
    let all = files(|n| n.ends_with(".lzvn"));
    assert!(all.len() >= 20);
    for (n, c, p) in &all {
        let mut out = vec![0u8; p.len()];
        assert_eq!(lzvn::decompress(c, &mut out), Ok(p.len()), "{n}");
        assert_eq!(&out, p, "{n}");
        if !p.is_empty() {
            // too small an output is an error, never a panic or a write past the end
            let mut small = vec![0u8; p.len() - 1];
            assert!(lzvn::decompress(c, &mut small).is_err(), "{n} small");
        }
    }
}

#[test]
fn lzvn_hand_built() {
    let mut out = [0u8; 64];
    // E3 'abc' | sml_d L0 M6 D3 | eos
    assert_eq!(lzvn::decompress(&[0xe3, 0x61, 0x62, 0x63, 0x18, 0x03, 0x06], &mut out), Ok(9));
    assert_eq!(&out[..9], b"abcabcabc");
    // then sml_m (prev distance 3) length 3 and a no-op in front
    assert_eq!(lzvn::decompress(&[0xe3, 0x61, 0x62, 0x63, 0x18, 0x03, 0x0e, 0xf3, 0x06], &mut out), Ok(12));
    assert_eq!(&out[..12], b"abcabcabcabc");
    // lrg_l: 16 literals
    let mut v = vec![0xe0, 0x00];
    v.extend_from_slice(b"0123456789abcdef");
    v.push(0x06);
    assert_eq!(lzvn::decompress(&v, &mut out), Ok(16));
    // lrg_d: L=1 M=3 D=0x0001 : 0b01_000_111
    assert_eq!(lzvn::decompress(&[0xe1, b'z', 0x47, 0x01, 0x00, b'q', 0x06], &mut out), Ok(5));
    assert_eq!(&out[..5], b"zqqqq");
    // errors: distance beyond output, distance 0 (previous distance without one), truncated operand, overrun
    assert_eq!(lzvn::decompress(&[0x18, 0x03, 0x06], &mut out), Err(Error::Corrupt));
    assert_eq!(lzvn::decompress(&[0xf3, 0x06], &mut out), Err(Error::Corrupt));
    assert_eq!(lzvn::decompress(&[0xe0], &mut out), Err(Error::Corrupt));
    assert_eq!(lzvn::decompress(&[0xe5, 1, 2], &mut out), Err(Error::Corrupt));
    assert_eq!(lzvn::decompress(&[0xe3, 1, 2, 3, 0x1e], &mut out), Err(Error::Corrupt)); // undefined opcode
    let mut tiny = [0u8; 2];
    assert_eq!(lzvn::decompress(&[0xe3, 1, 2, 3, 0x06], &mut tiny), Err(Error::TooBig));
}

#[test]
fn lzfse_vectors() {
    let all = files(|n| n.ends_with(".lzfse"));
    assert!(all.len() >= 30);
    for (n, c, p) in &all {
        let mut out = vec![0u8; p.len()];
        assert_eq!(lzfse::decompress(c, &mut out), Ok(p.len()), "{n}");
        assert_eq!(&out, p, "{n}");
    }
    let mut out = [0u8; 16];
    assert_eq!(lzfse::decompress(b"bvx-", &mut out), Ok(0));
    assert_eq!(lzfse::decompress(b"bvx$", &mut out), Ok(0));
    // a bvx2 block with a zero header is damaged (not "unsupported" any more)
    let mut b = b"bvx2".to_vec();
    b.extend_from_slice(&[0; 40]);
    assert_eq!(lzfse::decompress(&b, &mut out), Err(Error::Corrupt));
    assert_eq!(lzfse::decompress(b"junk", &mut out), Err(Error::Corrupt));
    // bvx2 vectors exist for every case and decode to the exact size; too small an output is an error
    let fse: Vec<_> = all.iter().filter(|(n, _, p)| (n.contains(".fse") || n.contains(".all.")) && !p.is_empty()).collect();
    assert!(fse.len() >= 30, "{}", fse.len());
    for (n, c, p) in fse {
        let mut small = vec![0u8; p.len() - 1];
        assert!(lzfse::decompress(c, &mut small).is_err(), "{n} small");
    }
}

/// One bvx2 block made by tools/lzcodec.py from the 32 bytes below (own data), embedded so that this check does
/// not depend on the generator.
const BVX2_HEX: &str = "62767832200000000c0050000003002006f25abe440a00309100000002bcb007c0f94b000000009c03700d00700df03ec0f7007c0f0000000000000000000000000000ef0300000000000000c0fb000000bc0f00000000000000000000f03e7c0fdf0300bc242fc94b0200000000000000000000000000000000000000000000000000000000000000000000000000000000081651030000000000000000c00a62767824";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

#[test]
fn lzfse_bvx2_embedded_block() {
    let c = unhex(BVX2_HEX);
    let mut out = [0u8; 64];
    assert_eq!(lzfse::decompress(&c, &mut out), Ok(32));
    assert_eq!(&out[..32], b"abcabcabcabcabcabcXYZ-abcabcabc!");
    // every single byte of the header and the tables flipped: an error or another result, never a panic
    for i in 0..c.len() {
        for bit in 0..8 {
            let mut m = c.clone();
            m[i] ^= 1 << bit;
            let mut o = [0u8; 64];
            if let Ok(k) = lzfse::decompress(&m, &mut o) {
                assert!(k <= 64);
            }
        }
    }
    // truncated at every length
    for n in 0..c.len() {
        let mut o = [0u8; 64];
        let r = lzfse::decompress(&c[..n], &mut o);
        if n < c.len() - 4 {
            assert!(r.is_err() || n == 0, "{n}");
        }
    }
}

#[test]
fn lzma_vectors() {
    let all = files(|n| n.ends_with(".bin"));
    assert!(all.len() >= 150, "{}", all.len());
    for (n, c, p) in &all {
        let mut out = vec![0u8; p.len()];
        assert_eq!(lzma::decompress(c, &mut out), Ok(p.len()), "{n}");
        assert_eq!(&out, p, "{n}");
        if !p.is_empty() && !n.contains("alone") {
            // (an "alone" stream of unknown length is simply cut at the end of the buffer: the caller checks the size)
            let mut small = vec![0u8; p.len() - 1];
            assert!(lzma::decompress(c, &mut small).is_err(), "{n} small");
        }
    }
}

fn mutate(rng: &mut Rng, c: &[u8]) -> Vec<u8> {
    let mut m = c.to_vec();
    match rng.next() % 5 {
        0 => {
            for _ in 0..1 + rng.next() % 4 {
                if !m.is_empty() {
                    let i = (rng.next() as usize) % m.len();
                    m[i] ^= 1 << (rng.next() % 8);
                }
            }
        }
        1 => {
            let n = (rng.next() as usize) % (m.len() + 1);
            m.truncate(n);
        }
        2 => {
            for _ in 0..1 + rng.next() % 8 {
                if !m.is_empty() {
                    let i = (rng.next() as usize) % m.len();
                    m[i] = rng.next() as u8;
                }
            }
        }
        3 => {
            let i = (rng.next() as usize) % (m.len() + 1);
            for _ in 0..1 + rng.next() % 16 {
                m.insert(i, rng.next() as u8);
            }
        }
        _ => {
            // random garbage with a plausible head
            let n = (rng.next() % 300) as usize;
            let head = m.get(..m.len().min(6)).unwrap_or(&[]).to_vec();
            m = head;
            for _ in 0..n {
                m.push(rng.next() as u8);
            }
        }
    }
    m
}

fn fuzz(suffix: &'static str, dec: fn(&[u8], &mut [u8]) -> hfsplus_ro::Result<usize>, mult: usize) {
    let all = files(|n| n.ends_with(suffix));
    let mut rng = Rng(0x9e3779b97f4a7c15);
    let mut ok = 0usize;
    let n = iters() * mult;
    for it in 0..n {
        let (_, c, p) = &all[(rng.next() as usize) % all.len()];
        let m = mutate(&mut rng, c);
        let sz = match it % 3 {
            0 => p.len(),
            1 => (rng.next() as usize) % (p.len() + 8),
            _ => p.len() + 1000,
        };
        let mut out = vec![0u8; sz];
        if let Ok(k) = dec(&m, &mut out) {
            assert!(k <= sz);
            ok += 1;
        }
    }
    eprintln!("{suffix}: {n} mutations, {ok} still decoded");
}

#[test]
fn fuzz_lzvn() {
    fuzz(".lzvn", lzvn::decompress, 6);
}
#[test]
fn fuzz_lzfse() {
    fuzz(".lzfse", lzfse::decompress, 6);
}
/// bvx2 specific mutations: bit flips and random bytes in the block headers / frequency tables / payloads of the
/// bvx2 vectors, ending in a decode with an output buffer of the right, a smaller and a larger size.
#[test]
fn fuzz_bvx2() {
    let all: Vec<_> = files(|n| n.ends_with(".lzfse")).into_iter().filter(|(n, c, _)| (n.contains(".fse") || n.contains(".all.")) && c.windows(4).any(|w| w == b"bvx2")).collect();
    assert!(all.len() >= 20);
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let n = iters() * 24; // 12000 at the default FUZZ_ITERS=500
    let mut ok = 0usize;
    for it in 0..n {
        let (_, c, p) = &all[(rng.next() as usize) % all.len()];
        let mut m = c.clone();
        let starts: Vec<usize> = (0..m.len().saturating_sub(4)).filter(|&i| &m[i..i + 4] == b"bvx2").collect();
        let at = starts[(rng.next() as usize) % starts.len()];
        for _ in 0..1 + rng.next() % 3 {
            // mostly inside the 32 byte header and the first 400 bytes (tables), sometimes anywhere
            let span = if rng.next() % 4 == 0 { m.len() - at } else { (m.len() - at).min(400) };
            let i = at + (rng.next() as usize) % span;
            match rng.next() % 3 {
                0 => m[i] ^= 1 << (rng.next() % 8),
                1 => m[i] = rng.next() as u8,
                _ => m[i] = 0xff,
            }
        }
        if it % 7 == 0 {
            let k = (rng.next() as usize) % (m.len() + 1);
            m.truncate(k);
        }
        let sz = match it % 3 {
            0 => p.len(),
            1 => (rng.next() as usize) % (p.len() + 8),
            _ => p.len() + 1000,
        };
        let mut out = vec![0u8; sz];
        if let Ok(k) = lzfse::decompress(&m, &mut out) {
            assert!(k <= sz);
            ok += 1;
        }
    }
    eprintln!("bvx2: {n} mutations, {ok} still decoded");
}

#[test]
fn fuzz_lzma() {
    fuzz(".bin", lzma::decompress, 6);
}
