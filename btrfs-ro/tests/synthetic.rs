//! Hand-built minimal images: what mkfs.btrfs 6.6 cannot make (subvolumes, compressed extents,
//! default-subvolume setting, hostile field values).
mod common;
use btrfs_ro::crc::{crc32c, name_hash};
use btrfs_ro::{Error, Kind, Volume};
use common::*;
use std::sync::Mutex;

type Item = ((u64, u8, u64), Vec<u8>);
const NODE: usize = 4096;
const IMG: usize = 8 << 20;
const FSID: [u8; 16] = [7; 16];

fn leaf(bytenr: u64, mut items: Vec<Item>) -> Vec<u8> {
    items.sort_by_key(|i| i.0);
    let mut b = vec![0u8; NODE];
    b[32..48].copy_from_slice(&FSID);
    b[48..56].copy_from_slice(&bytenr.to_le_bytes());
    b[96..100].copy_from_slice(&(items.len() as u32).to_le_bytes());
    let mut end = NODE - 101;
    for (i, ((o, t, off), d)) in items.iter().enumerate() {
        end -= d.len();
        let p = 101 + i * 25;
        b[p..p + 8].copy_from_slice(&o.to_le_bytes());
        b[p + 8] = *t;
        b[p + 9..p + 17].copy_from_slice(&off.to_le_bytes());
        b[p + 17..p + 21].copy_from_slice(&(end as u32).to_le_bytes());
        b[p + 21..p + 25].copy_from_slice(&(d.len() as u32).to_le_bytes());
        b[101 + end..101 + end + d.len()].copy_from_slice(d);
    }
    let c = crc32c(&b[32..]);
    b[0..4].copy_from_slice(&c.to_le_bytes());
    b
}

fn inode(mode: u32, size: u64, nlink: u32) -> Vec<u8> {
    let mut d = vec![0u8; 160];
    d[16..24].copy_from_slice(&size.to_le_bytes());
    d[40..44].copy_from_slice(&nlink.to_le_bytes());
    d[52..56].copy_from_slice(&mode.to_le_bytes());
    d
}

fn dirent(loc: (u64, u8, u64), ty: u8, name: &str) -> Vec<u8> {
    let mut d = vec![0u8; 30];
    d[0..8].copy_from_slice(&loc.0.to_le_bytes());
    d[8] = loc.1;
    d[9..17].copy_from_slice(&loc.2.to_le_bytes());
    d[27..29].copy_from_slice(&(name.len() as u16).to_le_bytes());
    d[29] = ty;
    d.extend_from_slice(name.as_bytes());
    d
}

fn entry(dir: u64, idx: u64, loc: (u64, u8, u64), ty: u8, name: &str) -> Vec<Item> {
    vec![((dir, 96, idx), dirent(loc, ty, name)), ((dir, 84, name_hash(name.as_bytes())), dirent(loc, ty, name))]
}

fn inline(comp: u8, ram: u64, data: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 21];
    d[8..16].copy_from_slice(&ram.to_le_bytes());
    d[16] = comp;
    d[20] = 0;
    d.extend_from_slice(data);
    d
}

fn regular(ty: u8, comp: u8, disk: u64, disk_len: u64, off: u64, num: u64) -> Vec<u8> {
    let mut d = vec![0u8; 53];
    d[8..16].copy_from_slice(&num.to_le_bytes());
    d[16] = comp;
    d[20] = ty;
    for (i, v) in [disk, disk_len, off, num].iter().enumerate() {
        d[21 + 8 * i..29 + 8 * i].copy_from_slice(&v.to_le_bytes());
    }
    d
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let py = "import zlib,sys;sys.stdout.buffer.write(zlib.compress(sys.stdin.buffer.read(),9))";
    let mut c = std::process::Command::new("python3").args(["-c", py]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
    std::io::Write::write_all(c.stdin.as_mut().unwrap(), data).unwrap();
    drop(c.stdin.take());
    c.wait_with_output().unwrap().stdout
}

const ROOT_TREE: u64 = 0x100000;
const FS5: u64 = 0x101000;
const FS256: u64 = 0x102000;
const CHUNK_TREE: u64 = 0x103000;
const DATA: u64 = 0x200000;

fn root_item(bytenr: u64) -> Vec<u8> {
    let mut d = vec![0u8; 439];
    d[176..184].copy_from_slice(&bytenr.to_le_bytes());
    d
}

fn image(default_sub: Option<u64>, text: &[u8]) -> Vec<u8> {
    let mut img = vec![0u8; IMG];
    let mut put = |at: u64, b: &[u8]| img[at as usize..at as usize + b.len()].copy_from_slice(b);
    let z = zlib(text);
    // data extents
    put(DATA, &vec![b'A'; 4096]);
    put(DATA + 4096, &vec![b'B'; 4096]);
    put(DATA + 8192, &z);
    let mut fs5: Vec<Item> = vec![((256, 1, 0), inode(0o040755, 0, 1))];
    let mut idx = 2;
    let mut add = |fs: &mut Vec<Item>, name: &str, ino: u64, ty: u8, mode: u32, size: u64, ext: Vec<Item>| {
        fs.extend(entry(256, idx, (ino, 1, 0), ty, name));
        idx += 1;
        fs.push(((ino, 1, 0), inode(mode, size, 1)));
        fs.extend(ext);
    };
    add(&mut fs5, "zinline", 257, 1, 0o100644, text.len() as u64, vec![((257, 108, 0), inline(1, text.len() as u64, &z))]);
    add(&mut fs5, "lzo", 258, 1, 0o100644, 10, vec![((258, 108, 0), inline(2, 10, b"xxxxxxxxxxxxxx"))]);
    add(&mut fs5, "zreg", 259, 1, 0o100644, text.len() as u64, vec![((259, 108, 0), regular(1, 1, DATA + 8192, z.len() as u64, 0, text.len() as u64))]);
    add(&mut fs5, "holes", 260, 1, 0o100644, 20480, vec![((260, 108, 0), regular(1, 0, DATA, 4096, 0, 4096)), ((260, 108, 16384), regular(1, 0, DATA + 4096, 4096, 0, 4096))]);
    add(&mut fs5, "prealloc", 261, 1, 0o100644, 8192, vec![((261, 108, 0), regular(2, 0, DATA, 8192, 0, 8192))]);
    add(&mut fs5, "enc", 262, 1, 0o100644, 4, vec![((262, 108, 0), { let mut e = inline(0, 4, b"abcd"); e[17] = 1; e })]);
    add(&mut fs5, "badext", 263, 1, 0o100644, 4096, vec![((263, 108, 0), regular(1, 0, 0x7fff_0000_0000, 4096, 0, 4096))]);
    add(&mut fs5, "zerolen", 264, 1, 0o100644, 4096, vec![((264, 108, 0), regular(1, 0, DATA, 4096, 0, 0))]);
    fs5.extend(entry(256, idx, (256, 132, 0), 2, "sub"));
    fs5[0].1[40] = 1;
    let mut fs256: Vec<Item> = vec![((256, 1, 0), inode(0o040700, 0, 1))];
    fs256.extend(entry(256, 2, (300, 1, 0), 1, "inside"));
    fs256.push(((300, 1, 0), inode(0o100600, 6, 1)));
    fs256.push(((300, 108, 0), inline(0, 6, b"nested")));
    let mut rt: Vec<Item> = vec![((5, 132, 0), root_item(FS5)), ((256, 132, 0), root_item(FS256))];
    if let Some(s) = default_sub {
        rt.push(((6, 84, name_hash(b"default")), dirent((s, 132, 0), 2, "default")));
    }
    put(ROOT_TREE, &leaf(ROOT_TREE, rt));
    put(FS5, &leaf(FS5, fs5));
    put(FS256, &leaf(FS256, fs256));
    // chunk: identity map of the first 8 MiB, one stripe on devid 1
    let mut ch = vec![0u8; 48 + 32];
    ch[0..8].copy_from_slice(&(IMG as u64).to_le_bytes());
    ch[24..32].copy_from_slice(&1u64.to_le_bytes());
    ch[44..46].copy_from_slice(&1u16.to_le_bytes());
    ch[48..56].copy_from_slice(&1u64.to_le_bytes());
    put(CHUNK_TREE, &leaf(CHUNK_TREE, vec![((256, 228, 0), ch.clone())]));
    // superblock
    let mut sb = vec![0u8; 4096];
    sb[32..48].copy_from_slice(&FSID);
    sb[48..56].copy_from_slice(&65536u64.to_le_bytes());
    sb[64..72].copy_from_slice(b"_BHRfS_M");
    sb[72..80].copy_from_slice(&9u64.to_le_bytes());
    sb[80..88].copy_from_slice(&ROOT_TREE.to_le_bytes());
    sb[88..96].copy_from_slice(&CHUNK_TREE.to_le_bytes());
    sb[112..120].copy_from_slice(&(IMG as u64).to_le_bytes());
    sb[120..128].copy_from_slice(&(1u64 << 20).to_le_bytes());
    sb[128..136].copy_from_slice(&6u64.to_le_bytes());
    sb[136..144].copy_from_slice(&1u64.to_le_bytes());
    sb[144..148].copy_from_slice(&4096u32.to_le_bytes());
    sb[148..152].copy_from_slice(&(NODE as u32).to_le_bytes());
    sb[160..164].copy_from_slice(&((17 + ch.len()) as u32).to_le_bytes());
    let mut arr = vec![0u8; 17];
    arr[0..8].copy_from_slice(&256u64.to_le_bytes());
    arr[8] = 228;
    arr.extend_from_slice(&ch);
    sb[811..811 + arr.len()].copy_from_slice(&arr);
    sb[299..308].copy_from_slice(b"synthetic");
    let c = crc32c(&sb[32..]);
    sb[0..4].copy_from_slice(&c.to_le_bytes());
    img[65536..65536 + 4096].copy_from_slice(&sb);
    img
}

fn open_mem(img: &[u8]) -> Result<Volume<Mem<'_>>, Error> {
    Volume::open(Mem { base: img, patches: vec![] }, img.len() as u64)
}

#[test]
fn subvolumes_compression_holes() {
    let text = b"hello hello hello compress me ".repeat(300);
    let img = image(None, &text);
    let v = open_mem(&img).unwrap();
    assert_eq!(v.label(), "synthetic");
    assert_eq!(v.default_subvolume(), 5);
    let mut es = Vec::new();
    v.read_dir(v.root(), &mut |e| {
        es.push(e.clone());
        true
    })
    .unwrap();
    let find = |n: &str| es.iter().find(|e| e.name == n).unwrap();
    let sub = find("sub");
    assert!(sub.is_subvolume && sub.is_dir);
    assert_eq!(btrfs_ro::unpack(sub.record), (256, 256));
    assert_eq!(v.stat(sub.record).unwrap().kind, Kind::Dir);
    let inner = v.lookup(sub.record, "inside").unwrap();
    assert_eq!(btrfs_ro::unpack(inner.record), (256, 300));
    let mut b = [0u8; 16];
    assert_eq!(v.read_file(inner.record, 0, &mut b).unwrap(), 6);
    assert_eq!(&b[..6], b"nested");
    // zlib inline and regular, at odd offsets
    for name in ["zinline", "zreg"] {
        let r = find(name).record;
        let mut all = vec![0u8; text.len() + 10];
        assert_eq!(v.read_file(r, 0, &mut all).unwrap(), text.len(), "{name}");
        assert_eq!(&all[..text.len()], &text[..], "{name}");
        let mut part = [0u8; 100];
        assert_eq!(v.read_file(r, 777, &mut part).unwrap(), 100);
        assert_eq!(&part[..], &text[777..877]);
    }
    // LZO: distinct error; encryption: unsupported
    let mut b = [0u8; 8];
    assert_eq!(v.read_file(find("lzo").record, 0, &mut b), Err(Error::Compression(2)));
    assert_eq!(v.read_file(find("enc").record, 0, &mut b), Err(Error::Unsupported));
    // holes and preallocated extents read as zeros
    let h = find("holes").record;
    let mut all = vec![9u8; 20480];
    assert_eq!(v.read_file(h, 0, &mut all).unwrap(), 20480);
    assert!(all[..4096].iter().all(|&c| c == b'A') && all[4096..16384].iter().all(|&c| c == 0) && all[16384..20480].iter().all(|&c| c == b'B'));
    let mut mid = [7u8; 5000];
    assert_eq!(v.read_file(h, 3000, &mut mid).unwrap(), 5000);
    assert!(mid[..1096].iter().all(|&c| c == b'A') && mid[1096..].iter().all(|&c| c == 0));
    let mut p = vec![5u8; 8192];
    assert_eq!(v.read_file(find("prealloc").record, 0, &mut p).unwrap(), 8192);
    assert!(p.iter().all(|&c| c == 0));
    // hostile extents: a bad physical address and a zero-length extent produce errors or zeros, never a hang
    let mut p = vec![5u8; 4096];
    assert!(v.read_file(find("badext").record, 0, &mut p).is_err());
    assert!(v.read_file(find("zerolen").record, 0, &mut p).is_ok());
}

#[test]
fn default_subvolume_setting() {
    let img = image(Some(256), b"x");
    let v = open_mem(&img).unwrap();
    assert_eq!(v.default_subvolume(), 256);
    let mut names = vec![];
    v.read_dir(v.root(), &mut |e| {
        names.push(e.name.clone());
        true
    })
    .unwrap();
    assert_eq!(names, ["inside"]);
}

#[test]
fn rejects_unsupported_and_corrupt() {
    let good = image(None, b"x");
    let patched = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut img = good.clone();
        let mut sb = img[65536..65536 + 4096].to_vec();
        f(&mut sb);
        let c = crc32c(&sb[32..]);
        sb[0..4].copy_from_slice(&c.to_le_bytes());
        img[65536..65536 + 4096].copy_from_slice(&sb);
        img
    };
    let e = |img: &Vec<u8>| open_mem(img).err();
    assert_eq!(e(&patched(&|sb| sb[136] = 2)), Some(Error::Unsupported)); // two devices
    assert_eq!(e(&patched(&|sb| sb[188] = 0x80)), Some(Error::Unsupported)); // RAID56
    assert_eq!(e(&patched(&|sb| sb[189] = 0x10)), Some(Error::Unsupported)); // zoned
    assert_eq!(e(&patched(&|sb| sb[196] = 1)), Some(Error::Unsupported)); // xxhash
    assert_eq!(e(&patched(&|sb| sb[148] = 100)), Some(Error::Corrupt)); // node size
    assert_eq!(e(&patched(&|sb| sb[160..164].copy_from_slice(&5000u32.to_le_bytes()))), Some(Error::Corrupt));
    let mut bad = good.clone();
    bad[65536 + 100] ^= 1; // superblock checksum
    assert_eq!(e(&bad), Some(Error::Corrupt));
    let mut bad = good.clone();
    bad[ROOT_TREE as usize + 200] ^= 1; // tree block checksum: the root tree cannot be read
    assert!(e(&bad).is_some());
    assert_eq!(e(&vec![0u8; IMG]), Some(Error::NotBtrfs));
    let _ = Mutex::new(());
}
