use hfsplus_ro::hfs::*;
use hfsplus_ro::ReadAt;
use hfsplus_ro::udif::*;
struct F(std::fs::File);
impl ReadAt for F { fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> { use std::os::unix::fs::FileExt; self.0.read_exact_at(buf, off).map_err(|_| ()) } }
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a[1] == "x" {
        let f = std::fs::File::open(&a[2]).unwrap(); let l = f.metadata().unwrap().len();
        let v = Volume::open(F(f), l).unwrap();
        let e = v.lookup_path(&a[3]).unwrap().unwrap();
        println!("{:?}", e.stat);
        match v.open_file(&e.stat) { Ok(f) => { let mut b = vec![0u8; f.size() as usize]; println!("{:?} size {}", v.read_file(&f, 0, &mut b), f.size()); } Err(e) => println!("open err {:?}", e) }
    } else {
        let want = std::fs::read(&a[3]).unwrap();
        let f = std::fs::File::open(&a[2]).unwrap(); let l = f.metadata().unwrap().len();
        let u = Udif::open(F(f), l).unwrap();
        let vols = find_volumes(&u); println!("{:?}", vols);
        let mut got = vec![0u8; want.len()];
        u.read_at(vols[0].0, &mut got).unwrap();
        let bad: Vec<usize> = (0..want.len()).step_by(512).filter(|&i| got[i..i+512] != want[i..i+512]).collect();
        println!("bad sectors {} first {:?}", bad.len(), &bad[..bad.len().min(5)]);
        for b in &u.blkx { println!("{:?}", b); }
    }
}
#[allow(dead_code)]
fn unused() {}
