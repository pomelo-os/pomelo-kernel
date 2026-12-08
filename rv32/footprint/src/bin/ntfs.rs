#![no_std]
#![no_main]
extern crate alloc;
#[path = "../rt.rs"]
mod rt;
use core::hint::black_box as bb;
struct M(&'static [u8]);
impl ntfs_ro::ReadAt for M {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let o = off as usize;
        buf.copy_from_slice(self.0.get(o..o + buf.len()).ok_or(())?);
        Ok(())
    }
}
#[unsafe(no_mangle)]
extern "C" fn fp_main() {
    if let Ok(v) = ntfs_ro::Volume::open(M(bb(&[0u8; 512])), 512) {
        bb(v.statfs());
        let mut b = [0u8; 64];
        bb(v.read_file(5, None, 0, &mut b));
        bb(v.stat(5));
        bb(v.streams(5));
    }
}
