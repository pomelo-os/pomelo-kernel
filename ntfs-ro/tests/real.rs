//! Tests against real and model images.  Oracles: mkntfs (volume layout), ntfs-3g tools (via
//! tools/check_oracles.py: ntfsfix, ntfsls, ntfscat) and tools/ntfsmodel.py (independent writer).
mod common;
use common::*;
use ntfs_ro::{Error, Kind};
use std::process::Command;

fn variants() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("small-4k", vec!["--small"]),
        ("small-512", vec!["--small", "--cluster", "512"]),
        ("small-1k-1k", vec!["--small", "--cluster", "1024", "--sector", "1024"]),
        ("small-4k-4k", vec!["--small", "--cluster", "4096", "--sector", "4096", "--mb", "64"]),
        ("small-64k", vec!["--small", "--cluster", "65536", "--mb", "1024"]),
    ]
}

#[test]
fn model_images_equal_manifest() {
    if !has_tools() {
        eprintln!("skipped: ntfs-3g tools missing");
        return;
    }
    let mut count = 0;
    for (name, args) in variants() {
        let (img, man) = model(name, &args);
        let v = open(&img);
        let mut got = Vec::new();
        manifest(&v, v.root(), "", &mut got);
        let want: Vec<String> = std::fs::read_to_string(&man).unwrap().lines().map(String::from).collect();
        assert_eq!(got, want, "{name}");
        let info = std::fs::read_to_string(format!("{}.info", man.display())).unwrap();
        let free: u64 = info.lines().find_map(|l| l.strip_prefix("free_clusters ")).unwrap().parse().unwrap();
        let sf = v.statfs().unwrap();
        assert_eq!(sf.free_clusters, free, "{name} free clusters (model bitmap)");
        assert_eq!(sf.total_clusters, v.total_clusters());
        assert_eq!(v.label(), "MODELVOL");
        assert_eq!(v.version(), (3, 1));
        assert!(v.is_clean() && !v.is_dirty());
        count += got.len();
    }
    eprintln!("{} manifest lines compared over {} layouts", count, variants().len());
}

#[test]
fn full_size_image_with_4gib_sparse() {
    if !has_tools() {
        return;
    }
    let (img, man) = model("full", &[]);
    let v = open(&img);
    let mut got = Vec::new();
    manifest(&v, v.root(), "", &mut got);
    let want: Vec<String> = std::fs::read_to_string(&man).unwrap().lines().map(String::from).collect();
    assert_eq!(got, want);
    // 420-file directory: multi-level tree, every name found by lookup
    let d = v.lookup(5, "big-dir").unwrap().record;
    let mut names = Vec::new();
    v.read_dir(d, &mut |e| {
        names.push((e.name.clone(), e.record));
        true
    })
    .unwrap();
    assert_eq!(names.len(), 420);
    for (n, r) in &names {
        assert_eq!(v.lookup(d, n).unwrap().record, *r);
        assert_eq!(v.lookup(d, &n.to_uppercase()).unwrap().record, *r);
    }
    assert_eq!(v.lookup(d, "file number 9999 with a longish name.txt").unwrap_err(), Error::NotFound);
    // read pieces of the 5 GiB sparse file past the 4 GiB mark
    let sp = v.lookup(v.lookup(5, "special").unwrap().record, "huge-sparse.bin").unwrap().record;
    let st = v.stat(sp).unwrap();
    assert_eq!(st.size, 5 * (1 << 30) + 1000);
    assert!(st.sparse);
    let mut b = [0xaau8; 64];
    assert_eq!(v.read_file(sp, None, 4 * (1 << 30) + 12345, &mut b).unwrap(), 64);
    assert!(b.iter().all(|&x| x == 0));
    assert_eq!(v.read_file(sp, None, 5 * (1 << 30) + 990, &mut b).unwrap(), 10);
    assert_eq!(v.read_file(sp, None, st.size, &mut b).unwrap(), 0);
}

#[test]
fn ntfs3g_oracle_agrees_with_model() {
    if !has_tools() {
        return;
    }
    for (name, args) in variants().into_iter().take(3) {
        let (img, man) = model(name, &args);
        let out = Command::new("python3").arg(root_dir().join("tools/check_oracles.py")).arg(&img).arg(&man).output().unwrap();
        assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stdout));
    }
}

#[test]
fn lookup_names_streams_links_times() {
    if !has_tools() {
        return;
    }
    let (img, _) = model("small-4k", &["--small"]);
    let v = open(&img);
    // case-insensitive, Unicode through $UpCase, DOS short name
    let a = v.lookup(5, "Mixed Case.TXT").unwrap();
    assert_eq!(v.lookup(5, "MIXED CASE.txt").unwrap().record, a.record);
    assert_eq!(v.lookup(5, "RÉSUMÉ-日本語-🍊.TXT").unwrap().record, v.lookup(5, "résumé-日本語-🍊.txt").unwrap().record);
    assert_eq!(v.lookup(5, "MIXEDC~1.TXT").unwrap().record, a.record);
    assert_eq!(v.lookup(5, "$MFT").unwrap_err(), Error::NotFound);
    assert_eq!(v.lookup(5, "nope").unwrap_err(), Error::NotFound);
    let mut listed = Vec::new();
    v.read_dir(5, &mut |e| {
        listed.push(e.name.clone());
        true
    })
    .unwrap();
    assert!(listed.iter().all(|n| n != "MIXEDC~1.TXT" && !n.starts_with('$')), "DOS names and metafiles are hidden: {listed:?}");
    // streams and hard links
    let d = v.lookup(5, "streams").unwrap().record;
    let f = v.lookup(d, "with-ads.txt").unwrap();
    let h = v.lookup(d, "hardlink.txt").unwrap();
    assert_eq!(f.record, h.record);
    assert_eq!(v.stat(f.record).unwrap().nlink, 2);
    let mut b = [0u8; 64];
    let n = v.read_file(f.record, Some("alt"), 0, &mut b).unwrap();
    assert_eq!(&b[..n], b"alternate data");
    let n = v.read_file(f.record, Some("ALT"), 0, &mut b).unwrap();
    assert_eq!(&b[..n], b"alternate data");
    let names: Vec<_> = v.streams(f.record).unwrap().into_iter().map(|s| s.name).collect();
    assert!(names.contains(&None) && names.contains(&Some("second".into())));
    assert_eq!(v.read_file(f.record, Some("missing"), 0, &mut b).unwrap_err(), Error::NotFound);
    // times: created t, modified t+1 (t = 1700000000)
    let st = v.stat(f.record).unwrap();
    assert_eq!(st.created, (1700000000, 123456700));
    assert_eq!(st.modified.0, 1700000001);
    assert_eq!(st.changed.0, 1700000002);
    assert_eq!(st.accessed, (1700000003, 900));
    // special kinds and errors
    let sp = v.lookup(5, "special").unwrap().record;
    let k = |n: &str| v.stat(v.lookup(sp, n).unwrap().record).unwrap().kind;
    assert_eq!(k("sym-abs"), Kind::Symlink);
    assert_eq!(k("junction"), Kind::Symlink);
    assert_eq!(k("wsl-link"), Kind::Symlink);
    assert_eq!(k("onedrive-placeholder.txt"), Kind::Opaque(0x9000601A));
    let rec = |n: &str| v.lookup(sp, n).unwrap().record;
    assert_eq!(v.read_file(rec("onedrive-placeholder.txt"), None, 0, &mut b).unwrap_err(), Error::Unsupported);
    assert_eq!(v.read_file(rec("wof-compressed.bin"), None, 0, &mut b).unwrap_err(), Error::WofUnsupported);
    assert_eq!(v.read_file(rec("efs-encrypted.bin"), None, 0, &mut b).unwrap_err(), Error::Encrypted);
    assert_eq!(v.read_file(sp, None, 0, &mut b).unwrap_err(), Error::IsDir);
    assert_eq!(v.read_dir(rec("sym-abs"), &mut |_| true).unwrap_err(), Error::NotDir);
    assert_eq!(v.readlink(rec("sym-abs")).unwrap(), "/dir/target.txt");
    assert_eq!(v.readlink(rec("junction")).unwrap(), "/Users/data");
    assert_eq!(v.readlink(5).unwrap_err(), Error::NotFound);
    // stale reference: wrong sequence number
    let t = v.lookup(5, "tiny.txt").unwrap();
    assert!(v.stat_checked(t.record, t.seq).is_ok());
    assert_eq!(v.stat_checked(t.record, t.seq.wrapping_add(7)).unwrap_err(), Error::NotFound);
    // extents: sparse file has holes, fragmented file has many runs
    let sparse = rec("sparse.bin");
    let ex = v.extents(sparse, None).unwrap();
    assert!(ex.iter().any(|e| e.lcn.is_none()) && ex.iter().any(|e| e.lcn.is_some()));
    let fr = v.lookup(v.lookup(5, "fragments").unwrap().record, "frag-150.bin").unwrap().record;
    assert_eq!(v.extents(fr, None).unwrap().len(), 150);
}

#[test]
fn random_reads_equal_sequential_reads() {
    if !has_tools() {
        return;
    }
    let (img, _) = model("small-4k", &["--small"]);
    let v = open(&img);
    let sp = v.lookup(5, "special").unwrap().record;
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for name in ["compressed.txt", "compressed-mixed.bin", "sparse.bin"] {
        let rec = v.lookup(sp, name).unwrap().record;
        let size = v.stat(rec).unwrap().size as usize;
        let mut whole = vec![0u8; size];
        assert_eq!(v.read_file(rec, None, 0, &mut whole).unwrap(), size);
        for _ in 0..300 {
            let off = (next() as usize) % (size + 10);
            let len = (next() as usize) % 150_000;
            let mut b = vec![0xeeu8; len];
            let n = v.read_file(rec, None, off as u64, &mut b).unwrap();
            let want = size.saturating_sub(off).min(len);
            assert_eq!(n, want, "{name} off={off} len={len}");
            assert_eq!(&b[..n], &whole[off.min(size)..off.min(size) + n], "{name} off={off} len={len}");
        }
    }
}

#[test]
fn bare_mkntfs_volume() {
    if !has_tools() {
        return;
    }
    let dir = root_dir().join("target").join("ntfs-test");
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("bare.img");
    let _ = std::fs::remove_file(&img);
    std::fs::File::create(&img).unwrap().set_len(32 << 20).unwrap();
    assert!(Command::new("mkntfs").args(["-F", "-f", "-Q", "-L", "BARE", "-c", "2048", "-s", "512"]).arg(&img).output().unwrap().status.success());
    let v = open(&img);
    assert_eq!(v.label(), "BARE");
    assert_eq!(v.cluster_size(), 2048);
    assert!(v.is_clean());
    let mut n = 0;
    v.read_dir(5, &mut |_| {
        n += 1;
        true
    })
    .unwrap();
    assert_eq!(n, 0, "only metafiles: nothing listed");
    for rec in [0u64, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11] {
        assert!(v.stat(rec).is_ok(), "metafile {rec}");
    }
    let mft = v.stat(0).unwrap();
    assert!(mft.size >= 16 * 1024);
    // $UpCase really is the table: lowercase letters fold
    let log = v.stat(2).unwrap();
    assert!(log.size > 1 << 20);
    // ntfsfix marks the volume for chkdsk: dirty/needs_chkdsk and not clean
    let copy = dir.join("bare-dirty.img");
    std::fs::copy(&img, &copy).unwrap();
    assert!(Command::new("ntfsfix").arg(&copy).output().unwrap().status.success());
    let d = open(&copy);
    assert!(d.is_dirty() || d.needs_chkdsk(), "flags {:#x}", d.volume_flags());
    assert!(!d.is_clean());
    // and `ntfsfix -d` clears it again
    assert!(Command::new("ntfsfix").arg("-d").arg(&copy).output().unwrap().status.success());
    assert!(open(&copy).is_clean());
}

#[test]
fn logfile_state_decides_cleanliness() {
    if !has_tools() {
        return;
    }
    let (img, _) = model("small-4k", &["--small"]);
    let dir = root_dir().join("target").join("ntfs-test");
    let copy = dir.join("log.img");
    std::fs::copy(&img, &copy).unwrap();
    let v = open(&copy);
    assert!(v.log_clean());
    let ex = v.extents(2, None).unwrap();
    let lcn = ex[0].lcn.unwrap();
    let off = lcn * v.cluster_size();
    drop(v);
    // a restart page whose restart area is not marked clean, with valid fixups
    let page_for = |flags: u16| {
        let mut p = vec![0u8; 4096];
        p[0..4].copy_from_slice(b"RSTR");
        p[4..6].copy_from_slice(&30u16.to_le_bytes());
        p[6..8].copy_from_slice(&9u16.to_le_bytes());
        p[16..20].copy_from_slice(&4096u32.to_le_bytes());
        p[20..24].copy_from_slice(&4096u32.to_le_bytes());
        p[24..26].copy_from_slice(&0x40u16.to_le_bytes());
        p[0x40..0x48].copy_from_slice(&100u64.to_le_bytes()); // current LSN
        p[0x40 + 8..0x40 + 10].copy_from_slice(&1u16.to_le_bytes()); // one client
        p[0x40 + 12..0x40 + 14].copy_from_slice(&0u16.to_le_bytes()); // client 0 in use
        p[0x40 + 14..0x40 + 16].copy_from_slice(&flags.to_le_bytes());
        // update sequence: usn 0x0101 at 30, saved sector tails after it
        p[30..32].copy_from_slice(&0x0101u16.to_le_bytes());
        for i in 1..9 {
            let (a, b) = (p[i * 512 - 2], p[i * 512 - 1]);
            p[30 + 2 * i] = a;
            p[30 + 2 * i + 1] = b;
            p[i * 512 - 2] = 1;
            p[i * 512 - 1] = 1;
        }
        p
    };
    use std::io::{Seek, SeekFrom, Write};
    for (flags, clean) in [(0u16, false), (2u16, true)] {
        let mut f = std::fs::OpenOptions::new().write(true).open(&copy).unwrap();
        f.seek(SeekFrom::Start(off)).unwrap();
        f.write_all(&page_for(flags)).unwrap();
        drop(f);
        let v = open(&copy);
        assert_eq!(v.log_clean(), clean, "restart flags {flags:#x}");
        assert_eq!(v.is_clean(), clean);
    }
}

#[test]
fn rejects_non_ntfs_and_odd_geometry() {
    use ntfs_ro::Volume;
    for fill in [0x00u8, 0xff] {
        let img = vec![fill; 1 << 20];
        let r = Volume::open(Overlay { base: &img, patches: vec![] }, img.len() as u64);
        assert!(matches!(r, Err(Error::NotNtfs)), "fill {fill:#x}");
    }
    // device shorter than the volume claims
    let (img, _) = model("small-4k", &["--small"]);
    let f = std::fs::File::open(&img).unwrap();
    let r = Volume::open(FileDev(std::sync::Mutex::new(f)), 1 << 20);
    assert!(matches!(r, Err(Error::NotNtfs)));
}
