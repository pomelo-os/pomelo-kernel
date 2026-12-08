use hfsplus_ro::apfs::*;
use hfsplus_ro::ReadAt;
struct F(std::fs::File);
impl ReadAt for F { fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> { use std::os::unix::fs::FileExt; self.0.read_exact_at(buf, off).map_err(|_| ()) } }
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let f = std::fs::File::open(&a[1]).unwrap(); let l = f.metadata().unwrap().len();
    match Container::open(F(f), l) {
        Err(e) => println!("open: {:?}", e),
        Ok(c) => { println!("xid {} vols {:?}", c.transaction_id(), c.volumes()); match c.open_volume(0) { Err(e) => println!("vol: {:?}", e), Ok(v) => { println!("{}", v.name()); let r = v.read_dir(2, &mut |e| { println!("{} {:?}", e.name, e.stat.kind); true }); println!("{:?}", r); } } }
    }
}
