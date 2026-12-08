#![no_std]
#![no_main]
extern crate alloc;
#[path = "../rt.rs"]
mod rt;
use core::hint::black_box as bb;
struct M(&'static [u8]);
impl squashfs_ro::volume::ReadAt for M {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let o = off as usize;
        buf.copy_from_slice(self.0.get(o..o + buf.len()).ok_or(())?);
        Ok(())
    }
}
#[unsafe(no_mangle)]
extern "C" fn fp_main() {
    if let Ok(mut v) = squashfs_ro::volume::Squashfs::open(M(bb(&[0u8; 96])), 96) {
        if let Ok(i) = v.inode(v.root()) {
            let mut b = [0u8; 64];
            bb(v.read_file(&i, 0, &mut b));
            bb(v.lookup(&i, b"x"));
            bb(v.read_link(&i));
            bb(v.read_dir(&i, &mut |_| true));
        }
    }
}
