//! btrfsdump IMAGE            volume info and recursive listing (path size mode kind)
//! btrfsdump -c IMAGE PATH    write the file's contents to stdout
use btrfs_ro::{Kind, ReadAt, Volume};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Mutex;

struct FileDev(Mutex<std::fs::File>);
impl ReadAt for FileDev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let mut f = self.0.lock().map_err(|_| ())?;
        f.seek(SeekFrom::Start(off)).map_err(|_| ())?;
        f.read_exact(buf).map_err(|_| ())
    }
}

fn list(v: &Volume<FileDev>, dir: u64, rel: &str, depth: u32) {
    let mut es = Vec::new();
    v.read_dir(dir, &mut |e| {
        es.push(e.clone());
        true
    })
    .unwrap();
    for e in es {
        let p = format!("{}/{}", rel, e.name);
        match v.stat(e.record) {
            Ok(s) => println!("{} {} {:o} {:?}{}", p, s.size, s.mode, s.kind, if e.is_subvolume { " (subvolume)" } else { "" }),
            Err(err) => println!("{} stat failed {:?}", p, err),
        }
        if e.is_dir && depth < 40 {
            list(v, e.record, &p, depth + 1);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cat = args.get(1).map(|s| s == "-c").unwrap_or(false);
    let img = &args[if cat { 2 } else { 1 }];
    let f = std::fs::File::open(img).unwrap();
    let len = f.metadata().unwrap().len();
    let v = Volume::open(FileDev(Mutex::new(f)), len).expect("open");
    if cat {
        let mut rec = v.root();
        for part in args[3].split('/').filter(|p| !p.is_empty()) {
            rec = v.lookup(rec, part).expect("lookup").record;
        }
        let mut buf = vec![0u8; 1 << 20];
        let mut off = 0;
        loop {
            let n = v.read_file(rec, off, &mut buf).expect("read");
            if n == 0 {
                break;
            }
            std::io::stdout().write_all(&buf[..n]).unwrap();
            off += n as u64;
        }
        return;
    }
    let sf = v.statfs().unwrap();
    println!("label \"{}\" nodesize {} sectorsize {} generation {} default subvol {} clusters {} free {} log tree {}", v.label(), v.node_size(), v.sector_size(), v.generation(), v.default_subvolume(), sf.total_clusters, sf.free_clusters, v.has_log_tree());
    let _ = Kind::File;
    list(&v, v.root(), "", 0);
}
