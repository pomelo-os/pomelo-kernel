//! Compiles the arm64 glue source (unchanged, via #[path]) against stand-ins for the kernel items it uses, and runs it.
extern crate alloc;

mod errno {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Errno(pub i32);
    pub const EPERM: Errno = Errno(1);
    pub const EIO: Errno = Errno(5);
    pub const EINVAL: Errno = Errno(22);
    pub const EROFS: Errno = Errno(30);
}
mod sync {
    pub struct Spinlock<T>(std::sync::Mutex<T>);
    impl<T> Spinlock<T> {
        pub fn new(v: T) -> Self {
            Spinlock(std::sync::Mutex::new(v))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}
mod mm {
    pub mod paging {
        pub fn phys_to_virt(pa: u64) -> u64 {
            pa
        }
    }
}
mod drivers {
    use std::sync::atomic::{AtomicBool, Ordering};
    pub trait BlockDev: Send + Sync {
        fn capacity_sectors(&self) -> u64;
        fn read(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), crate::errno::Errno>;
        fn write(&self, sector: u64, segs: &[(u64, usize)]) -> Result<(), crate::errno::Errno>;
        fn writable(&self) -> bool {
            false
        }
        fn raw_unaligned(&self) -> bool {
            true
        }
    }
    pub static ROOT: AtomicBool = AtomicBool::new(true);
    pub fn is_root() -> bool {
        ROOT.load(Ordering::SeqCst)
    }
    pub static REGISTERED: std::sync::Mutex<Vec<(String, std::sync::Arc<dyn BlockDev>)>> = std::sync::Mutex::new(Vec::new());
    pub fn register_disk(name: String, d: std::sync::Arc<dyn BlockDev>) {
        REGISTERED.lock().unwrap().push((name, d));
    }
}

#[path = "../../glue/arm64_nor_blockdev.rs"]
mod glue;

use errno::*;
use nor_core::NorFlash;
use nor_sim::*;
use std::sync::atomic::Ordering;

#[test]
fn block_view_is_read_only_and_raw_view_is_root_only() {
    let mut sim = SimNor::new(SimConfig::small(1 << 20, 4096, 256));
    let data: Vec<u8> = (0..8192u32).map(|i| (i * 3) as u8).collect();
    sim.program(4096, &data).unwrap();
    let dev = glue::register("mtdblock0", sim);
    let disks = drivers::REGISTERED.lock().unwrap();
    let (name, d) = &disks[0];
    assert_eq!(name, "mtdblock0");
    assert_eq!(d.capacity_sectors(), 2048);
    assert!(!d.writable());
    assert!(!d.raw_unaligned());
    // read sectors 8..24 (byte offset 4096..12288) into two segments
    let mut a = vec![0u8; 2048];
    let mut b = vec![0u8; 6144];
    d.read(8, &[(a.as_mut_ptr() as u64, a.len()), (b.as_mut_ptr() as u64, b.len())]).unwrap();
    assert_eq!(&a[..], &data[..2048]);
    assert_eq!(&b[..], &data[2048..8192]);
    // errors
    let mut c = vec![0u8; 512];
    assert_eq!(d.read(2048, &[(c.as_mut_ptr() as u64, 512)]), Err(EINVAL));
    assert_eq!(d.read(u64::MAX, &[(c.as_mut_ptr() as u64, 512)]), Err(EINVAL));
    assert_eq!(d.read(0, &[(c.as_mut_ptr() as u64, 100)]), Err(EINVAL));
    assert_eq!(d.write(0, &[(c.as_ptr() as u64, 512)]), Err(EROFS));

    // raw MTD: root only, every call
    drivers::ROOT.store(false, Ordering::SeqCst);
    assert_eq!(glue::NorMtd::open(&dev, false).err(), Some(EPERM));
    drivers::ROOT.store(true, Ordering::SeqCst);
    let ro = glue::NorMtd::open(&dev, false).unwrap();
    let rw = glue::NorMtd::open(&dev, true).unwrap();
    assert_eq!(rw.info(), glue::MtdInfo { size: 1 << 20, erasesize: 4096, writesize: 1 });
    let mut buf = [0u8; 4];
    ro.read(4096, &mut buf).unwrap();
    assert_eq!(&buf, &data[..4]);
    assert_eq!(ro.write(0, &[0]), Err(EPERM)); // read-only open
    assert_eq!(ro.erase(0, 4096), Err(EPERM));
    rw.erase(4096, 4096).unwrap();
    rw.write(4096, b"raw").unwrap();
    ro.read(4096, &mut buf).unwrap();
    assert_eq!(&buf[..3], b"raw");
    assert_eq!(rw.erase(1, 4096), Err(EINVAL));
    assert_eq!(rw.erase(1 << 20, 4096), Err(EINVAL));
    assert_eq!(rw.write((1 << 20) - 1, &[0, 0]), Err(EINVAL));
    // privileges dropped after open: the descriptor is no longer usable
    drivers::ROOT.store(false, Ordering::SeqCst);
    assert_eq!(rw.read(0, &mut buf), Err(EPERM));
    assert_eq!(rw.write(0, &[0]), Err(EPERM));
    assert_eq!(rw.erase(0, 4096), Err(EPERM));
    drivers::ROOT.store(true, Ordering::SeqCst);
    assert_eq!(glue::errno_of(nor_core::Error::Timeout), EIO);
}
