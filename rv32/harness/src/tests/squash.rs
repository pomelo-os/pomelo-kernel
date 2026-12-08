use super::T;
use alloc::vec::Vec;
use squashfs_ro::volume::{ReadAt, Squashfs};

struct Mem(Vec<u8>);
impl ReadAt for Mem {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let o = usize::try_from(off).map_err(|_| ())?;
        buf.copy_from_slice(self.0.get(o..o.checked_add(buf.len()).ok_or(())?).ok_or(())?);
        Ok(())
    }
}
fn put(v: &mut [u8], at: usize, b: &[u8]) {
    v[at..at + b.len()].copy_from_slice(b);
}
/// Minimal uncompressed image: root dir inode at ref 0, a regular file inode at ref 32 stored in fragment 0
/// (raw 100-byte fragment block), with the file's fragment offset set to `frag_off`.
pub fn image(frag_off: u32, size: u32) -> Vec<u8> {
    let mut v = alloc::vec![0u8; 308];
    put(&mut v, 0, b"hsqs");
    put(&mut v, 4, &2u32.to_le_bytes()); // inodes
    put(&mut v, 12, &4096u32.to_le_bytes());
    put(&mut v, 16, &1u32.to_le_bytes()); // fragments
    put(&mut v, 20, &1u16.to_le_bytes()); // gzip
    put(&mut v, 22, &12u16.to_le_bytes()); // block_log
    put(&mut v, 24, &0x0200u16.to_le_bytes()); // flags: no xattrs
    put(&mut v, 26, &1u16.to_le_bytes()); // id count
    put(&mut v, 28, &4u16.to_le_bytes());
    put(&mut v, 32, &0u64.to_le_bytes()); // root ref
    put(&mut v, 40, &308u64.to_le_bytes()); // bytes used
    put(&mut v, 48, &188u64.to_le_bytes()); // id table
    put(&mut v, 56, &u64::MAX.to_le_bytes()); // no xattr table
    put(&mut v, 64, &96u64.to_le_bytes()); // inode table
    put(&mut v, 72, &202u64.to_le_bytes()); // dir table
    put(&mut v, 80, &162u64.to_le_bytes()); // fragment table
    // inode table block
    put(&mut v, 96, &(0x8000u16 | 64).to_le_bytes());
    let it = 98;
    put(&mut v, it, &1u16.to_le_bytes()); // root: basic dir
    put(&mut v, it + 2, &0o755u16.to_le_bytes());
    put(&mut v, it + 12, &1u32.to_le_bytes());
    put(&mut v, it + 20, &2u32.to_le_bytes()); // nlink
    put(&mut v, it + 24, &3u16.to_le_bytes()); // file_size 3 = empty
    let f = it + 32;
    put(&mut v, f, &2u16.to_le_bytes()); // basic file
    put(&mut v, f + 2, &0o644u16.to_le_bytes());
    put(&mut v, f + 12, &2u32.to_le_bytes());
    put(&mut v, f + 16, &0u32.to_le_bytes()); // blocks_start
    put(&mut v, f + 20, &0u32.to_le_bytes()); // fragment 0
    put(&mut v, f + 24, &frag_off.to_le_bytes());
    put(&mut v, f + 28, &size.to_le_bytes());
    // fragment table: pointer, then one metadata block with one entry
    put(&mut v, 162, &170u64.to_le_bytes());
    put(&mut v, 170, &(0x8000u16 | 16).to_le_bytes());
    put(&mut v, 172, &208u64.to_le_bytes());
    put(&mut v, 180, &((1u32 << 24) | 100).to_le_bytes());
    // id table
    put(&mut v, 188, &196u64.to_le_bytes());
    put(&mut v, 196, &(0x8000u16 | 4).to_le_bytes());
    v
}

pub fn add(v: &mut Vec<T>) {
    v.push(("squashfs_image_opens", || {
        let img = image(0, 10);
        let mut s = Squashfs::open(Mem(img.clone()), img.len() as u64).expect("open");
        let i = s.inode(32).expect("file inode");
        let mut b = [0u8; 10];
        assert_eq!(s.read_file(&i, 0, &mut b), Ok(10));
    }));
    // fragment offset from the wire (u32): the inode parser must refuse it before `frag_off as usize + inb` can overflow
    v.push(("squashfs_frag_off_u32max_refused", || {
        let img = image(u32::MAX, 10);
        let mut s = Squashfs::open(Mem(img.clone()), img.len() as u64).expect("open");
        assert!(s.inode(32).is_err());
        let img = image(4095, 10);
        let mut s = Squashfs::open(Mem(img.clone()), img.len() as u64).expect("open");
        let i = s.inode(32).expect("file inode");
        let mut b = [0u8; 8];
        assert!(s.read_file(&i, 2, &mut b).is_err()); // runs past the 100-byte fragment: Corrupt
    }));
}
