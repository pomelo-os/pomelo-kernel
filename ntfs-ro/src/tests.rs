use crate::lznt1;
use crate::rec::*;
use alloc::vec;
use alloc::vec::Vec;

#[test]
fn fixups_roundtrip_and_reject() {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&48u16.to_le_bytes());
    rec[6..8].copy_from_slice(&3u16.to_le_bytes());
    rec[48..50].copy_from_slice(&0xBEEFu16.to_le_bytes());
    rec[50..52].copy_from_slice(&[0x11, 0x22]);
    rec[52..54].copy_from_slice(&[0x33, 0x44]);
    rec[510..512].copy_from_slice(&0xBEEFu16.to_le_bytes());
    rec[1022..1024].copy_from_slice(&0xBEEFu16.to_le_bytes());
    let mut ok = rec.clone();
    apply_fixups(&mut ok).unwrap();
    assert_eq!(&ok[510..512], &[0x11, 0x22]);
    assert_eq!(&ok[1022..1024], &[0x33, 0x44]);
    let mut torn = rec.clone();
    torn[1023] ^= 1; // a torn write: the second sector does not carry the update sequence number
    assert!(apply_fixups(&mut torn).is_err());
    let mut bad_count = rec.clone();
    bad_count[6] = 5;
    assert!(apply_fixups(&mut bad_count).is_err());
    let mut bad_ofs = rec.clone();
    bad_ofs[4] = 0xff;
    bad_ofs[5] = 0xff;
    assert!(apply_fixups(&mut bad_ofs).is_err());
}

#[test]
fn runs_decode() {
    // 8 clusters at LCN 0x100, then a 4-cluster hole, then 2 clusters at -0x10 relative
    let map = [0x21, 0x08, 0x00, 0x01, 0x01, 0x04, 0x11, 0x02, 0xf0, 0x00];
    let mut out = Vec::new();
    let end = decode_runs(&map, 0, 0x1000, &mut out).unwrap();
    assert_eq!(end, 14);
    assert_eq!(out[0], Run { vcn: 0, len: 8, lcn: Some(0x100) });
    assert_eq!(out[1], Run { vcn: 8, len: 4, lcn: None });
    assert_eq!(out[2], Run { vcn: 12, len: 2, lcn: Some(0xf0) });
    // beyond the volume, negative LCN, truncated, zero length
    for bad in [&[0x21u8, 0x08, 0x00, 0x20, 0x00][..], &[0x11, 0x02, 0x80, 0x00], &[0x21, 0x08, 0x00], &[0x01, 0x00, 0x00], &[0x19, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0]] {
        let mut o = Vec::new();
        assert!(decode_runs(bad, 0, 0x1000, &mut o).is_err(), "{bad:?}");
    }
    // sparse holes may be larger than the volume
    let mut o = Vec::new();
    decode_runs(&[0x04, 0x00, 0x00, 0x00, 0x40, 0x00], 0, 100, &mut o).unwrap();
    assert_eq!(o[0].len, 0x4000_0000);
}

#[test]
fn attribute_iteration_is_bounds_checked() {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[20..22].copy_from_slice(&56u16.to_le_bytes());
    rec[24..28].copy_from_slice(&200u32.to_le_bytes());
    // resident attribute with a value pointing outside itself
    rec[56..60].copy_from_slice(&0x10u32.to_le_bytes());
    rec[60..64].copy_from_slice(&32u32.to_le_bytes());
    rec[72..76].copy_from_slice(&1000u32.to_le_bytes());
    rec[76..78].copy_from_slice(&24u16.to_le_bytes());
    let mut it = attrs(&rec);
    assert!(it.next().unwrap().is_err());
    assert!(it.next().is_none());
    // attribute length zero / running past bytes_in_use
    rec[60..64].copy_from_slice(&0u32.to_le_bytes());
    assert!(attrs(&rec).next().unwrap().is_err());
    rec[60..64].copy_from_slice(&4000u32.to_le_bytes());
    assert!(attrs(&rec).next().unwrap().is_err());
}

#[test]
fn lznt1_vectors() {
    // Stored chunk (uncompressed flag clear): 4 bytes of data -> header 0x3003 is for 4 bytes
    let stored = [0x03, 0x30, b'a', b'b', b'c', b'd', 0, 0];
    assert_eq!(lznt1::decompress(&stored, 100).unwrap(), b"abcd");
    // "ab" + a match (offset 2, length 6) -> "abababab": flags 0b100, tok: pos=2 => 4 offset bits, 12 length bits
    let tok = (((2 - 1) as u16) << 12) | (6 - 3) as u16;
    let data = [0x04, b'a', b'b', tok as u8, (tok >> 8) as u8];
    let mut chunk = vec![(0x8000 | 0x3000 | (data.len() as u16 - 1)) as u8, ((0x8000u16 | 0x3000 | (data.len() as u16 - 1)) >> 8) as u8];
    chunk.extend_from_slice(&data);
    chunk.extend_from_slice(&[0, 0]);
    assert_eq!(lznt1::decompress(&chunk, 100).unwrap(), b"abababab");
    // output bound, bad back-reference, truncated chunk, overlong output
    assert!(lznt1::decompress(&chunk, 5).is_err());
    let bad_off = [0x03, 0xb0, 0x01, 0x00, 0xff, 0xff]; // match before any output
    assert!(lznt1::decompress(&bad_off, 1000).is_err());
    assert!(lznt1::decompress(&[0xff, 0xbf, 1, 2], 10).is_err());
    // real data: produced by tools/ntfsmodel.py's compressor, verified by ntfs-3g (ntfscat) on a real image
    let sample: &[u8] = &[
        0x33, 0xb0, 0x00, 0x54, 0x68, 0x65, 0x20, 0x71, 0x75, 0x69, 0x63, 0x00, 0x6b, 0x20, 0x62, 0x72, 0x6f, 0x77, 0x6e, 0x20, 0x00, 0x66, 0x6f, 0x78, 0x20, 0x6a, 0x75, 0x6d, 0x70, 0x00, 0x73, 0x20, 0x6f, 0x76, 0x65, 0x72, 0x20, 0x74, 0x01, 0x00, 0xf0, 0x6c, 0x61, 0x7a, 0x79, 0x20, 0x64, 0x6f, 0x08, 0x67, 0x2e, 0x20, 0x57, 0xb0, 0x00, 0x00,
    ];
    let out = lznt1::decompress(sample, 1000).unwrap();
    assert_eq!(out, b"The quick brown fox jumps over the lazy dog. ".repeat(3));

}

#[test]
fn lznt1_never_panics_on_garbage() {
    let mut x = 0x1234_5678u64;
    for _ in 0..20_000 {
        let n = (x % 300) as usize;
        let mut v = Vec::new();
        for _ in 0..n {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            v.push(x as u8);
        }
        if let Ok(o) = lznt1::decompress(&v, 8192) {
            assert!(o.len() <= 8192);
        }
    }
}

#[test]
fn path_conversion() {
    use crate::volume_tests::convert;
    assert_eq!(convert("\\??\\C:\\a\\b", false), "/a/b");
    assert_eq!(convert("..\\x\\y", true), "../x/y");
    assert_eq!(convert("D:\\", false), "/");
    assert_eq!(convert("rel", false), "/rel");
}
