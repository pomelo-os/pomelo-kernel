//! ntfsmanifest IMAGE: `MANIFEST D path` / `MANIFEST F size fnv path` / `MANIFEST L path -> target` for the whole tree
//! (same format as tools/exfatmodel.py and user/t_fs2.c; bytewise-sorted names; metafiles excluded; opaque reparse points omitted).
use ntfs_ro::{Kind, ReadAt, Volume};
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

fn walk(v: &Volume<FileDev>, dir: u64, rel: &str) {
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
                walk(v, e.record, &path);
            }
            Kind::Symlink => println!("MANIFEST L {} -> {}", path, v.readlink(e.record).unwrap()),
            Kind::Opaque(_) => println!("MANIFEST L {} -> -", path),
            Kind::File => {
                let mut h = 0xcbf29ce484222325u64;
                let mut buf = vec![0u8; 1 << 20];
                let mut off = 0;
                let mut unreadable = false;
                loop {
                    match v.read_file(e.record, None, off, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            h = fnv(h, &buf[..n]);
                            off += n as u64;
                        }
                        Err(_) => {
                            // WOF-compressed, encrypted: contents unreadable by design
                            unreadable = true;
                            break;
                        }
                    }
                }
                if unreadable {
                    println!("MANIFEST L {} -> -", path);
                } else {
                    println!("MANIFEST F {} {:016x} {}", off, h, path);
                }
            }
        }
    }
}

fn main() {
    let f = std::fs::File::open(std::env::args().nth(1).unwrap()).unwrap();
    let len = f.metadata().unwrap().len();
    let v = Volume::open(FileDev(Mutex::new(f)), len).unwrap();
    walk(&v, v.root(), "");
}
