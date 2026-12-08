//! partdump IMAGE: print what the parser sees, one partition per line:
//!   scheme=gpt|mbr|none sig=<hex>  then  N start sectors type partuuid [label]
use partparse::{names, scan, Kind, Scheme};
use std::io::{Read, Seek, SeekFrom};

fn main() {
    let path = std::env::args().nth(1).expect("image");
    let mut f = std::fs::File::open(&path).unwrap();
    let total = f.metadata().unwrap().len() / 512;
    let mut rd = |off: u64, buf: &mut [u8]| f.seek(SeekFrom::Start(off)).is_ok() && f.read_exact(buf).is_ok();
    let p = scan(&mut rd, total);
    let s = match p.scheme { Scheme::Gpt => "gpt", Scheme::Mbr => "mbr", Scheme::None => "none" };
    println!("scheme={} mbrsig={:08x} guid={}", s, p.mbr_signature, p.disk_guid.map(|g| names::guid_string(&g)).unwrap_or_default());
    for q in &p.parts {
        match &q.kind {
            Kind::Mbr { ptype, active, logical, .. } => println!(
                "{} {} {} type={:02x} active={} logical={} partuuid={}",
                q.number, q.start, q.sectors, ptype, *active as u8, *logical as u8, names::mbr_partuuid(p.mbr_signature, q.number)
            ),
            Kind::Gpt { type_guid, guid, name, .. } => {
                println!("{} {} {} type={} partuuid={} name={}", q.number, q.start, q.sectors, names::guid_string(type_guid), names::guid_string(guid), name)
            }
        }
    }
    for n in &p.notes { eprintln!("note: {}", n); }
}
