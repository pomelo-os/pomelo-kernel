use super::T;
use alloc::vec::Vec;
use fuse_proto::*;

fn dirent_with_namelen(nl: u32) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 24 + 8];
    b[16..20].copy_from_slice(&nl.to_le_bytes());
    b
}
pub fn add(v: &mut Vec<T>) {
    // wire name length 0xFFFFFFFF: `24 + nl + 7` overflows a 32-bit usize before the MAX_NAME check
    v.push(("fuse_dirent_namelen_u32max", || {
        let b = dirent_with_namelen(u32::MAX);
        let mut out = Vec::new();
        assert!(parse_dirents(&b, &mut out).is_err());
    }));
    v.push(("fuse_dirent_namelen_near_wrap", || {
        for nl in [0xFFFF_FFE8u32, 0xFFFF_FFE9, 0xFFFF_FFF0, 0x8000_0000, 0x7FFF_FFFF, 256] {
            let b = dirent_with_namelen(nl);
            let mut out = Vec::new();
            assert!(parse_dirents(&b, &mut out).is_err());
        }
    }));
    v.push(("fuse_reply_len_u32max", || {
        let mut m = alloc::vec![0u8; 16];
        m[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_reply(&m, usize::MAX).is_err());
    }));
    v.push(("fuse_attr_size_over_4g", || {
        let mut b = alloc::vec![0u8; 88];
        b[8..16].copy_from_slice(&(1u64 << 32).to_le_bytes());
        b[60..64].copy_from_slice(&0o100644u32.to_le_bytes());
        // either rejected or representable as u64; must not panic
        let _ = parse_attr(&b);
    }));
    v.push(("fuse_init_max_write_u32max", || {
        let mut b = alloc::vec![0u8; 24];
        b[0..4].copy_from_slice(&7u32.to_le_bytes());
        b[4..8].copy_from_slice(&31u32.to_le_bytes());
        b[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        let r = parse_init(&b).unwrap();
        assert!(r.max_write <= MAX_IO);
    }));
}
