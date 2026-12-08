//! Build LVM2 test images:
//!   mklvm <vg> <extent-sectors> <size-sectors> <n-pvs> <out-prefix> <lv-spec>...
//! lv-spec:  lin:NAME:EXTENTS            linear, allocated from the PVs in order
//!           str:NAME:EXTENTS:N:UNIT     striped over N PVs, UNIT sectors per stripe unit
//! Writes <out-prefix>0.img, <out-prefix>1.img, ...
use lvm2::write::*;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 7 {
        eprintln!("usage: mklvm <vg> <extent-sectors> <size-sectors> <n-pvs> <out-prefix> <lv-spec>...");
        std::process::exit(2);
    }
    let (vg, ext, size, n): (&str, u64, u64, usize) = (&a[1], a[2].parse().unwrap(), a[3].parse().unwrap(), a[4].parse().unwrap());
    let pvs: Vec<PvSpec> = (0..n).map(|i| PvSpec { uuid: format!("{:0>32}", format!("pomelopv{i}x")), size_sectors: size }).collect();
    let mut next = vec![0u64; n];
    let cap = pe_count(&pvs[0], ext);
    let mut lvs = Vec::new();
    for spec in &a[6..] {
        let p: Vec<&str> = spec.split(':').collect();
        let extents: u64 = p[2].parse().unwrap();
        match p[0] {
            "lin" => {
                let mut left = extents;
                let mut segments = Vec::new();
                for pv in 0..n {
                    let take = left.min(cap - next[pv]);
                    if take > 0 {
                        segments.push(SegSpec { extent_count: take, stripes: vec![(pv, next[pv])], stripe_size: 0 });
                        next[pv] += take;
                        left -= take;
                    }
                }
                assert_eq!(left, 0, "not enough space for {}", p[1]);
                lvs.push(LvSpec { name: p[1].into(), segments });
            }
            "str" => {
                let (k, unit): (usize, u64) = (p[3].parse().unwrap(), p[4].parse().unwrap());
                assert_eq!(extents % k as u64, 0);
                let per = extents / k as u64;
                let stripes: Vec<(usize, u64)> = (0..k).map(|pv| (pv, next[pv])).collect();
                for pv in 0..k {
                    assert!(next[pv] + per <= cap, "not enough space for {}", p[1]);
                    next[pv] += per;
                }
                lvs.push(LvSpec { name: p[1].into(), segments: vec![SegSpec { extent_count: extents, stripes, stripe_size: unit }] });
            }
            _ => panic!("bad lv spec {spec}"),
        }
    }
    let text = vg_text(vg, "pomelovguuidxxxxxxxxxxxxxxxxxxxx", 1, ext, &pvs, &lvs);
    for (i, pv) in pvs.iter().enumerate() {
        let mut img = vec![0u8; (size * 512) as usize];
        write_pv(&mut img, pv, &text);
        std::fs::write(format!("{}{}.img", a[5], i), img).unwrap();
    }
    println!("{text}");
}
