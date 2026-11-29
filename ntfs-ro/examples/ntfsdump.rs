//! ntfsdump IMAGE [path...]: volume info and recursive listing; `cat PATH` style via `ntfsdump IMAGE -c PATH [stream]`.
use ntfs_ro::{Kind, ReadAt, Volume};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Mutex;

pub struct FileDev(pub Mutex<std::fs::File>);
impl ReadAt for FileDev {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let mut f = self.0.lock().map_err(|_| ())?;
        f.seek(SeekFrom::Start(off)).map_err(|_| ())?;
        f.read_exact(buf).map_err(|_| ())
    }
}

fn resolve(v: &Volume<FileDev>, path: &str) -> Result<u64, ntfs_ro::Error> {
    let mut rec = v.root();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        rec = v.lookup(rec, part)?.record;
    }
    Ok(rec)
}

fn walk(v: &Volume<FileDev>, dir: u64, rel: &str) {
    let mut list = Vec::new();
    if let Err(e) = v.read_dir(dir, &mut |e| {
        list.push(e.clone());
        true
    }) {
        println!("ERR read_dir {} {:?}", rel, e);
    }
    for e in list {
        let path = format!("{}/{}", rel, e.name);
        match v.stat(e.record) {
            Ok(st) => println!("{} {} {:?} nlink={} flags={:#x} mtime={}.{:09}", path, st.size, st.kind, st.nlink, st.dos_flags, st.modified.0, st.modified.1),
            Err(err) => println!("{} ERR {:?}", path, err),
        }
        if e.is_dir {
            walk(v, e.record, &path);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let f = std::fs::File::open(&args[1]).unwrap();
    let len = f.metadata().unwrap().len();
    let v = match Volume::open(FileDev(Mutex::new(f)), len) {
        Ok(v) => v,
        Err(e) => {
            println!("open failed: {:?}", e);
            std::process::exit(1);
        }
    };
    if args.len() >= 4 && args[2] == "-c" {
        let rec = resolve(&v, &args[3]).unwrap();
        let stream = args.get(4).map(|s| s.as_str());
        let mut off = 0u64;
        let mut buf = vec![0u8; 1 << 20];
        let out = std::io::stdout();
        let mut out = out.lock();
        loop {
            let n = v.read_file(rec, stream, off, &mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).unwrap();
            off += n as u64;
        }
        return;
    }
    println!("label={:?} version={:?} serial={:016x} cluster={} clusters={} record={} dirty={} chkdsk={} clean={} flags={:#x}", v.label(), v.version(), v.serial(), v.cluster_size(), v.total_clusters(), v.mft_record_size(), v.is_dirty(), v.needs_chkdsk(), v.is_clean(), v.volume_flags());
    match v.statfs() {
        Ok(s) => println!("statfs total={} free={} mft_records={}", s.total_clusters, s.free_clusters, s.mft_records),
        Err(e) => println!("statfs ERR {:?}", e),
    }
    let _ = Kind::File;
    if args.len() > 2 {
        for p in &args[2..] {
            match resolve(&v, p).and_then(|r| v.stat(r)) {
                Ok(st) => println!("{} {:?}", p, st),
                Err(e) => println!("{} ERR {:?}", p, e),
            }
        }
    } else {
        walk(&v, v.root(), "");
    }
}
