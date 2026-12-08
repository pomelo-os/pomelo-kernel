use super::*;

fn attr_bytes(mode: u32, size: u64) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 88];
    b[8..16].copy_from_slice(&size.to_le_bytes());
    b[60..64].copy_from_slice(&mode.to_le_bytes());
    b[64..68].copy_from_slice(&0u32.to_le_bytes());
    b
}

#[test]
fn request_header() {
    let mut r = build_request(op::LOOKUP, 7, Cred { uid: 1, gid: 2, pid: 3 }, &[b"abc\0"]).unwrap();
    set_unique(&mut r, 99);
    assert_eq!(r.len(), IN_HDR + 4);
    assert_eq!(rd32(&r, 0) as usize, r.len());
    assert_eq!(rd32(&r, 4), op::LOOKUP);
    assert_eq!(rd64(&r, 8), 99);
    assert_eq!(rd64(&r, 16), 7);
    assert_eq!((rd32(&r, 24), rd32(&r, 28), rd32(&r, 32)), (1, 2, 3));
}

#[test]
fn request_too_big() {
    let big = alloc::vec![0u8; MAX_MSG];
    assert_eq!(build_request(op::WRITE, 1, Cred::default(), &[&big]), Err(Error::TooBig));
}

#[test]
fn reply_checks() {
    let mk = |len: u32, err: i32, extra: usize| {
        let mut m = Vec::new();
        put32(&mut m, len);
        put32(&mut m, err as u32);
        put64(&mut m, 5);
        m.extend(core::iter::repeat(0u8).take(extra));
        m
    };
    let ok = parse_reply(&mk(16 + 4, 0, 4), 64).unwrap();
    assert_eq!((ok.unique, ok.errno, ok.payload), (5, 0, 4));
    assert_eq!(parse_reply(&mk(16, -2, 0), 0).unwrap().errno, 2);
    assert!(parse_reply(&mk(20, 0, 8), 64).is_err(), "length field must match");
    assert_eq!(parse_reply(&mk(16, 5, 0), 0).err(), Some(Error::BadErrno), "positive errno");
    assert_eq!(parse_reply(&mk(16, -5000, 0), 0).err(), Some(Error::BadErrno));
    assert!(parse_reply(&mk(20, -2, 4), 64).is_err(), "error with payload");
    assert_eq!(parse_reply(&mk(16 + 100, 0, 100), 10).err(), Some(Error::TooBig));
    assert!(parse_reply(&[0u8; 8], 0).is_err());
}

#[test]
fn attr_types() {
    assert!(parse_attr(&attr_bytes(S_IFREG | 0o644, 10)).is_ok());
    assert!(parse_attr(&attr_bytes(S_IFDIR | 0o755, 0)).is_ok());
    assert!(parse_attr(&attr_bytes(0o020000, 0)).is_err(), "char device");
    assert!(parse_attr(&attr_bytes(S_IFREG, u64::MAX)).is_err(), "huge size");
    assert_eq!(parse_attr(&attr_bytes(S_IFREG, 1)).unwrap().nlink, 1, "nlink 0 -> 1");
}

#[test]
fn entry_ids() {
    let mk = |id: u64| {
        let mut b = alloc::vec![0u8; ENTRY_OUT];
        b[0..8].copy_from_slice(&id.to_le_bytes());
        b[16..24].copy_from_slice(&1_000_000u64.to_le_bytes());
        b[40..40 + 88].copy_from_slice(&attr_bytes(S_IFREG | 0o600, 3));
        b
    };
    assert!(parse_entry(&mk(0)).is_err());
    assert!(parse_entry(&mk(ROOT_ID)).is_err());
    let e = parse_entry(&mk(42)).unwrap();
    assert_eq!(e.nodeid, 42);
    assert_eq!(e.entry_ttl, (MAX_TTL_SECS, 0), "ttl clamped");
}

#[test]
fn init_negotiation() {
    let mut b = Vec::new();
    for v in [7u32, 31, 0, 0, 0, 65536] {
        put32(&mut b, v);
    }
    let r = parse_init(&b).unwrap();
    assert_eq!((r.minor, r.max_write), (31, 65536));
    let mut old = Vec::new();
    put32(&mut old, 7);
    put32(&mut old, 12);
    assert_eq!(parse_init(&old).unwrap().max_write, 4096);
    let mut bad = Vec::new();
    put32(&mut bad, 6);
    put32(&mut bad, 31);
    assert!(parse_init(&bad).is_err());
    assert_eq!(rd32(&init_args(), 4), KERNEL_MINOR);
}

#[test]
fn names_and_links() {
    assert!(valid_name(b"a.txt"));
    assert!(!valid_name(b""));
    assert!(!valid_name(b"a/b"));
    assert!(!valid_name(b"a\0b"));
    assert!(!valid_name(&alloc::vec![b'x'; 256]));
    assert_eq!(parse_link(b"../x").unwrap(), "../x");
    assert!(parse_link(b"").is_err());
    assert!(parse_link(&[0xff, 0xfe]).is_err());
}

fn dirent(name: &[u8], ino: u64) -> Vec<u8> {
    let mut b = Vec::new();
    put64(&mut b, ino);
    put64(&mut b, 1);
    put32(&mut b, name.len() as u32);
    put32(&mut b, 8);
    b.extend_from_slice(name);
    while b.len() % 8 != 0 {
        b.push(0);
    }
    b
}

#[test]
fn dirents() {
    let mut buf = dirent(b".", 1);
    buf.extend(dirent(b"..", 1));
    buf.extend(dirent(b"hello", 5));
    buf.extend(dirent(b"a/b", 6));
    buf.extend(dirent(b"x", 7));
    let mut out = Vec::new();
    parse_dirents(&buf, &mut out).unwrap();
    let names: Vec<&[u8]> = out.iter().map(|d| d.name).collect();
    assert_eq!(names, [&b"hello"[..], &b"x"[..]]);
    // truncated record
    let mut t = dirent(b"hello", 5);
    t.truncate(t.len() - 4);
    assert!(parse_dirents(&t, &mut Vec::new()).is_err());
    // namelen larger than the buffer
    let mut l = dirent(b"hello", 5);
    l[16..20].copy_from_slice(&200u32.to_le_bytes());
    assert!(parse_dirents(&l, &mut Vec::new()).is_err());
}

// RV32 audit: a wire name length near u32::MAX must be rejected before it enters `24 + nl + 7` (overflows a 32-bit usize).
#[test]
fn dirent_namelen_near_u32max_is_invalid() {
    for nl in [u32::MAX, 0xFFFF_FFE9, 0xFFFF_FFE8, 0x8000_0000, 256] {
        let mut b = alloc::vec![0u8; 32];
        b[16..20].copy_from_slice(&nl.to_le_bytes());
        let mut out = Vec::new();
        assert_eq!(parse_dirents(&b, &mut out), Err(Error::Invalid), "nl={nl:#x}");
    }
}
