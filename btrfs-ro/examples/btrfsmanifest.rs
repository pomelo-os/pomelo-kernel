//! btrfsmanifest IMAGE: `MANIFEST D path` / `MANIFEST F size fnv path` / `MANIFEST L path -> target` for the whole tree
//! (same format as ntfsmanifest; bytewise-sorted names).  Unreadable files print as `L path -> -`.
use btrfs_ro::{Kind, ReadAt, Volume};
use std::io::{Read, Seek, SeekFrom};
use std::sync::Mutex;

struct FileDev(Mutex<std::fs::File>);
impl ReadAt for FileDev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let mut f = self.0.lock().map_err(|_| ())?;
        f.seek(SeekFrom::Start(off)).map_err(|_| ())?;
        f.read_exact(buf).map_err(|_| ())
    }
}

fn fnv(mut h: u64, p: &[u8]) -> u64 {
    for &b in p {
        h = (h ^ b as u64).wrapping_mul(0x100000001b3);
    }
    h
}

fn walk(v: &Volume<FileDev>, dir: u64, rel: &str, depth: u32) {
    let mut list = Vec::new();
    v.read_dir(dir, &mut |e| {
        list.push(e.clone());
        true
    })
    .unwrap();
    list.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    for e in list {
        let path = format!("{}/{}", rel, e.name);
        let st = v.stat(e.record).unwrap();
        match st.kind {
            Kind::Dir => {
                println!("MANIFEST D {}", path);
                if depth < 40 {
                    walk(v, e.record, &path, depth + 1);
                }
            }
            Kind::Symlink => println!("MANIFEST L {} -> {}", path, v.readlink(e.record).unwrap()),
            Kind::File => {
                let mut h = 0xcbf29ce484222325u64;
                let mut buf = vec![0u8; 1 << 20];
                let mut off = 0;
                let mut bad = false;
                loop {
                    match v.read_file(e.record, off, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            h = fnv(h, &buf[..n]);
                            off += n as u64;
                        }
                        Err(_) => {
                            bad = true;
                            break;
                        }
                    }
                }
                if bad {
                    println!("MANIFEST L {} -> -", path);
                } else {
                    println!("MANIFEST F {} {:016x} {}", st.size, h, path);
                }
            }
            other => println!("MANIFEST S {} {:?} {:#x}", path, other, st.rdev),
        }
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("image");
    let f = std::fs::File::open(&path).unwrap();
    let len = f.metadata().unwrap().len();
    let v = Volume::open(FileDev(Mutex::new(f)), len).unwrap();
    walk(&v, v.root(), "", 0);
}
