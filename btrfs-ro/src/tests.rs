use crate::crc::*;
use crate::inflate::zlib_decompress;

#[test]
fn crc_vectors() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
}

#[test]
fn inflate_python() {
    // zlib streams made by the host's zlib at several levels, with repeats and random data
    let py = r#"
import zlib,sys,random
r=random.Random(1)
data=[b"",b"a",b"hello hello hello hello"*50,bytes(r.randrange(256) for _ in range(5000)),(b"abc"*1000+bytes(r.randrange(4) for _ in range(20000)))]
for d in data:
    for lvl in (0,1,6,9):
        c=zlib.compress(d,lvl)
        print(d.hex()[:0]+str(len(d)),zlib.crc32(d),c.hex())
"#;
    let out = std::process::Command::new("python3").arg("-c").arg(py).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let mut n = 0;
    for l in text.lines() {
        let f: Vec<&str> = l.split(' ').collect();
        let len: usize = f[0].parse().unwrap();
        let c: Vec<u8> = (0..f[2].len() / 2).map(|i| u8::from_str_radix(&f[2][2 * i..2 * i + 2], 16).unwrap()).collect();
        let d = zlib_decompress(&c, 1 << 20).unwrap();
        assert_eq!(d.len(), len);
        n += 1;
        assert!(zlib_decompress(&c, len.saturating_sub(1)).is_err() || len == 0);
    }
    assert_eq!(n, 20);
}

#[test]
fn inflate_garbage() {
    let mut x = 12345u32;
    for _ in 0..20000 {
        let mut v = vec![0x78u8, 0x9c];
        for _ in 0..64 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            v.push((x >> 24) as u8);
        }
        let _ = zlib_decompress(&v, 1 << 16);
    }
}
