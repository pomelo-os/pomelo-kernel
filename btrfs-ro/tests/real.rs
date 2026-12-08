mod common;
use common::*;
use std::process::Command;

fn check_layout(name: &str, size: u64, args: &[&str]) {
    if !has_tools() {
        eprintln!("skipping: no btrfs tools");
        return;
    }
    let img = mkfs(name, size, args);
    // oracle 1: btrfs check on the image we are about to read
    let chk = Command::new("btrfs").args(["check", "--readonly"]).arg(&img).output().unwrap();
    assert!(chk.status.success(), "{name}: btrfs check: {}", String::from_utf8_lossy(&chk.stdout));
    let v = open(&img);
    // oracle 2: the host's view of the source directory (sizes, hashes, link targets, names)
    let expected = host_manifest(&source_tree());
    let got = crate_manifest(&v);
    let miss: Vec<_> = expected.iter().filter(|l| !got.contains(l)).take(5).collect();
    let extra: Vec<_> = got.iter().filter(|l| !expected.contains(l)).take(5).collect();
    assert!(miss.is_empty() && extra.is_empty() && expected.len() == got.len(), "{name}: missing {miss:?} unexpected {extra:?}");
    // lookup by hash finds every name
    let mut n = 0;
    let mut names = Vec::new();
    v.read_dir(v.root(), &mut |e| {
        names.push(e.name.clone());
        true
    })
    .unwrap();
    for nm in &names {
        assert_eq!(v.lookup(v.root(), nm).unwrap().name, *nm);
        n += 1;
    }
    assert!(v.lookup(v.root(), "no such name").is_err());
    let many = v.lookup(v.root(), "many").unwrap().record;
    let mut count = 0;
    v.read_dir(many, &mut |e| {
        assert_eq!(v.lookup(many, &e.name).unwrap().record, e.record);
        count += 1;
        true
    })
    .unwrap();
    assert_eq!(count, 1500);
    // statfs against the superblock dump
    let sf = v.statfs().unwrap();
    let dump = Command::new("btrfs").args(["inspect-internal", "dump-super"]).arg(&img).output().unwrap();
    let text = String::from_utf8_lossy(&dump.stdout).to_string();
    let field = |k: &str| text.lines().find_map(|l| l.strip_prefix(k).map(|r| r.trim().parse::<u64>().unwrap())).unwrap();
    assert_eq!(sf.total_clusters, field("total_bytes") / field("sectorsize"));
    assert_eq!(v.node_size() as u64, field("nodesize"));
    assert_eq!(v.generation(), field("generation"));
    println!("{name}: {} manifest lines, {n} names looked up", got.len());
}

#[test]
fn default_16k() {
    check_layout("default", 512, &[]);
}
#[test]
fn nodesize_4k() {
    check_layout("n4k", 512, &["-n", "4096", "-s", "4096"]);
}
#[test]
fn nodesize_64k_dup() {
    check_layout("n64k", 512, &["-n", "65536", "-m", "dup", "-d", "single"]);
}
#[test]
fn explicit_holes() {
    check_layout("holes", 512, &["-O", "^no-holes"]);
}
#[test]
fn single_metadata() {
    check_layout("single", 512, &["-m", "single", "-d", "single", "-n", "32768"]);
}

#[test]
fn restore_oracle() {
    // `btrfs restore` extracts every file with the real implementation: the contents must equal ours.
    if !has_tools() {
        return;
    }
    let img = mkfs("restore", 512, &[]);
    let out = work().join("restored");
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let r = Command::new("btrfs").args(["restore", "-S", "-m"]).arg(&img).arg(&out).output().unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let mut a = host_manifest(&out);
    let mut b = crate_manifest(&open(&img));
    a.retain(|l| !l.starts_with("MANIFEST S"));
    b.retain(|l| !l.starts_with("MANIFEST S"));
    // restore does not recreate hard links' extra names identically for FIFOs; compare files and directories
    let keep = |l: &String| l.starts_with("MANIFEST F") || l.starts_with("MANIFEST D");
    a.retain(keep);
    b.retain(keep);
    assert_eq!(a, b);
}

#[test]
fn metadata_fields() {
    if !has_tools() {
        return;
    }
    let img = mkfs("meta", 512, &["-L", "my label"]);
    let v = open(&img);
    assert_eq!(v.label(), "my label");
    let l = v.lookup(v.root(), "fifo").unwrap();
    assert_eq!(v.stat(l.record).unwrap().kind, btrfs_ro::Kind::Fifo);
    let h = v.lookup(v.root(), "hard").unwrap();
    let hs = v.stat(h.record).unwrap();
    assert_eq!(hs.nlink, 2);
    assert_eq!(hs.size, 100);
    let sp = v.lookup(v.lookup(v.root(), "sp").unwrap().record, "sparse").unwrap().record;
    let mut b = [1u8; 4];
    v.read_file(sp, 200 << 20, &mut b).unwrap();
    assert_eq!(&b, b"tail");
    v.read_file(sp, 100 << 20, &mut b).unwrap();
    assert_eq!(b, [0; 4]);
    assert!(v.stat(0xdead_beef).is_err());
}
