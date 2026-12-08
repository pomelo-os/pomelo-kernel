// SPDX-License-Identifier: GPL-2.0-only
//! `esp-mkimage`: ELF32 -> ESP app image for the ESP-IDF second-stage bootloader, image verification, partition table
//! generation / dump.  The image layout comes from the author's memory of esp_image_format.h; it has not been loaded by a real
//! bootloader.  `verify` re-checks structure, checksum and SHA-256 with the same code the generator uses (so it is a
//! self-consistency check, not independent validation).
use esp_boot::elf;
use esp_boot::flash::RamFlash;
use esp_boot::image::{self, BuildOpts, BuildSeg};
use esp_boot::partition::{self, ParseOpts, PartitionTable};
use esp_regs::Chip;

pub const USAGE: &str = "\
usage:
  esp-mkimage image  --chip c3|c5|c6|p4 --elf IN.elf -o OUT.bin [--no-hash] [--zero-fill] [--flash-mode qio|qout|dio|dout]
                     [--flash-size 1MB|2MB|4MB|8MB|16MB|32MB] [--flash-speed NIBBLE] [--min-rev N]
  esp-mkimage verify --chip c3|c5|c6|p4 IMAGE.bin
  esp-mkimage ptable --csv IN.csv -o OUT.bin [--offset 0x8000] [--flash-size 4MB]
  esp-mkimage dump   TABLE.bin [--flash-size 4MB]
  esp-mkimage layout --flash-size 4MB --app-size 1M [-o OUT.csv]
The tool has not been validated against a real ESP-IDF bootloader; flash a spare board first.";

pub fn parse_chip(s: &str) -> Result<Chip, String> {
    match s.to_ascii_lowercase().as_str() {
        "c3" | "esp32c3" => Ok(Chip::C3),
        "c5" | "esp32c5" => Ok(Chip::C5),
        "c6" | "esp32c6" => Ok(Chip::C6),
        "p4" | "esp32p4" => Ok(Chip::P4),
        _ => Err(format!("unknown chip '{s}'")),
    }
}

fn parse_size(s: &str) -> Result<u32, String> {
    let t = s.trim().to_ascii_uppercase();
    let t = t.strip_suffix('B').unwrap_or(&t);
    let (num, mult) = match t.chars().last() {
        Some('K') => (&t[..t.len() - 1], 1024u64),
        Some('M') => (&t[..t.len() - 1], 1024 * 1024),
        _ => (t, 1),
    };
    let v = if let Some(h) = num.strip_prefix("0X") { u64::from_str_radix(h, 16) } else { num.parse::<u64>() }.map_err(|_| format!("bad number '{s}'"))?;
    u32::try_from(v.checked_mul(mult).ok_or("overflow")?).map_err(|_| format!("too large '{s}'"))
}

fn flash_size_code(bytes: u32) -> Result<u8, String> {
    match bytes {
        0x10_0000 => Ok(0),
        0x20_0000 => Ok(1),
        0x40_0000 => Ok(2),
        0x80_0000 => Ok(3),
        0x100_0000 => Ok(4),
        0x200_0000 => Ok(5),
        _ => Err(format!("unsupported flash size {bytes:#x}")),
    }
}

struct Args {
    pos: Vec<String>,
    opts: Vec<(String, Option<String>)>,
}

fn split_args(a: &[String]) -> Result<Args, String> {
    const FLAGS: [&str; 2] = ["--no-hash", "--zero-fill"];
    let mut pos = Vec::new();
    let mut opts = Vec::new();
    let mut i = 0;
    while i < a.len() {
        let s = &a[i];
        if s.starts_with('-') && s.len() > 1 {
            if FLAGS.contains(&s.as_str()) {
                opts.push((s.clone(), None));
            } else {
                let v = a.get(i + 1).ok_or_else(|| format!("{s} needs a value"))?;
                opts.push((s.clone(), Some(v.clone())));
                i += 1;
            }
        } else {
            pos.push(s.clone());
        }
        i += 1;
    }
    Ok(Args { pos, opts })
}

impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.opts.iter().find(|(n, _)| n == k).and_then(|(_, v)| v.as_deref())
    }
    fn has(&self, k: &str) -> bool {
        self.opts.iter().any(|(n, _)| n == k)
    }
    fn need(&self, k: &str) -> Result<&str, String> {
        self.get(k).ok_or_else(|| format!("missing {k}"))
    }
}

/// Result of a command: files to write and text for stdout.
#[derive(Default, Debug)]
pub struct Output {
    pub files: Vec<(String, Vec<u8>)>,
    pub text: String,
    pub warnings: Vec<String>,
}

/// Pure core: `read` supplies file contents so tests need no filesystem.
pub fn run(args: &[String], read: &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<Output, String> {
    let cmd = args.first().ok_or_else(|| USAGE.to_string())?;
    let a = split_args(&args[1..])?;
    let mut out = Output::default();
    match cmd.as_str() {
        "image" => {
            let chip = parse_chip(a.need("--chip")?)?;
            let elf_bytes = read(a.need("--elf")?)?;
            let e = elf::parse(&elf_bytes).map_err(|x| format!("ELF: {x:?}"))?;
            let zero_fill = a.has("--zero-fill");
            let mut segs = Vec::new();
            for s in &e.segs {
                let mut data = s.data.to_vec();
                if (s.memsz as usize) > data.len() {
                    if zero_fill {
                        data.resize(s.memsz as usize, 0);
                    } else {
                        out.warnings.push(format!("segment {:#x}: {} bytes of zero-fill (.bss) not stored; the kernel must clear them", s.paddr, s.memsz as usize - data.len()));
                    }
                }
                segs.push(BuildSeg { addr: s.paddr, data });
            }
            let mut o = BuildOpts::new(chip, e.entry);
            o.hash = !a.has("--no-hash");
            if let Some(m) = a.get("--flash-mode") {
                o.spi_mode = match m {
                    "qio" => 0,
                    "qout" => 1,
                    "dio" => 2,
                    "dout" => 3,
                    _ => return Err(format!("bad flash mode '{m}'")),
                };
            }
            if let Some(sz) = a.get("--flash-size") {
                o.flash_size = flash_size_code(parse_size(sz)?)?;
            }
            if let Some(sp) = a.get("--flash-speed") {
                o.spi_speed = u8::try_from(parse_size(sp)?).ok().filter(|v| *v < 16).ok_or("flash speed must be a nibble")?;
            }
            if let Some(r) = a.get("--min-rev") {
                o.min_rev = u16::try_from(parse_size(r)?).map_err(|_| "min-rev too large")?;
            }
            let img = image::build_image(&segs, &o).map_err(|x| format!("image: {x:?}"))?;
            out.text = format!("{}: {} segments, entry {:#010x}, {} bytes{}\n", chip.name(), count_segs(&img), e.entry, img.len(), if o.hash { ", sha256 appended" } else { "" });
            out.files.push((a.need("-o")?.to_string(), img));
        }
        "verify" => {
            let chip = parse_chip(a.need("--chip")?)?;
            let path = a.pos.first().ok_or("missing IMAGE.bin")?;
            let bytes = read(path)?;
            let mut f = RamFlash::new(bytes.len());
            f.load(0, &bytes);
            let info = image::verify_image(&mut f, 0, bytes.len() as u32, Some(chip)).map_err(|x| format!("verify: {x:?}"))?;
            image::check_for_chip(&info, chip).map_err(|x| format!("memory map: {x:?}"))?;
            out.text = format!("OK: {} segments, entry {:#010x}, {} bytes{}\n", info.segments.len(), info.header.entry, info.total_len, if info.sha256.is_some() { ", sha256 ok" } else { ", no hash" });
            if (info.total_len as usize) < bytes.len() {
                out.warnings.push(format!("{} trailing bytes after the image", bytes.len() - info.total_len as usize));
            }
        }
        "ptable" => {
            let csv = String::from_utf8(read(a.need("--csv")?)?).map_err(|_| "CSV is not UTF-8".to_string())?;
            let off = a.get("--offset").map(parse_size).transpose()?.unwrap_or(partition::DEFAULT_TABLE_OFFSET);
            let t = PartitionTable::from_csv(&csv, off).map_err(|x| format!("CSV: {x:?}"))?;
            if let Some(fs) = a.get("--flash-size") {
                t.validate(parse_size(fs)?, off).map_err(|x| format!("validate: {x:?}"))?;
            }
            let bytes = t.to_bytes().map_err(|x| format!("table: {x:?}"))?;
            out.text = format!("{} partitions, table {} bytes\n", t.entries.len(), bytes.len());
            out.files.push((a.need("-o")?.to_string(), bytes));
        }
        "dump" => {
            let bytes = read(a.pos.first().ok_or("missing TABLE.bin")?)?;
            let t = PartitionTable::parse(&bytes, ParseOpts::default()).map_err(|x| format!("parse: {x:?}"))?;
            if let Some(fs) = a.get("--flash-size") {
                t.validate(parse_size(fs)?, partition::DEFAULT_TABLE_OFFSET).map_err(|x| format!("validate: {x:?}"))?;
            }
            out.text = t.to_csv();
        }
        "layout" => {
            let fs = parse_size(a.need("--flash-size")?)?;
            let app = parse_size(a.need("--app-size")?)?;
            let t = partition::default_layout(fs, app).ok_or("no valid layout for these sizes")?;
            out.text = t.to_csv();
            if let Some(p) = a.get("-o") {
                out.files.push((p.to_string(), t.to_csv().into_bytes()));
            }
        }
        _ => return Err(USAGE.to_string()),
    }
    Ok(out)
}

fn count_segs(img: &[u8]) -> u8 {
    img.get(1).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn elf_to_image_to_verify() {
        let elf = elf::build_test_elf(0x4200_0020, &[(0x4200_0020, &[0x13, 0, 0, 0, 0x6f, 0, 0, 0], 8), (0x3FC8_0000, &[1, 2, 3, 4], 100)]);
        let mut files: HashMap<String, Vec<u8>> = HashMap::new();
        files.insert("k.elf".into(), elf);
        let rd = |p: &str| files.get(p).cloned().ok_or(format!("no file {p}"));
        let o = run(&s(&["image", "--chip", "c3", "--elf", "k.elf", "-o", "k.bin", "--flash-size", "4MB"]), &rd).unwrap();
        assert_eq!(o.files.len(), 1);
        assert_eq!(o.warnings.len(), 1, "bss warning");
        assert!(o.text.contains("2 segments"), "{}", o.text);
        let img = o.files[0].1.clone();
        assert_eq!(img[3] >> 4, 2);
        files.insert("k.bin".into(), img.clone());
        let rd2 = |p: &str| files.get(p).cloned().ok_or(format!("no file {p}"));
        let v = run(&s(&["verify", "--chip", "c3", "k.bin"]), &rd2).unwrap();
        assert!(v.text.starts_with("OK"), "{}", v.text);
        assert!(run(&s(&["verify", "--chip", "c6", "k.bin"]), &rd2).is_err());
        // zero-fill stores the .bss
        let z = run(&s(&["image", "--chip", "c3", "--elf", "k.elf", "-o", "z.bin", "--zero-fill", "--no-hash"]), &rd2).unwrap();
        assert!(z.warnings.is_empty());
        assert!(z.files[0].1.len() > img.len() - 32 + 60);
        // corrupt -> verify fails
        let mut bad = img;
        bad[30] ^= 1;
        files.insert("bad.bin".into(), bad);
        let rd3 = |p: &str| files.get(p).cloned().ok_or(format!("no file {p}"));
        assert!(run(&s(&["verify", "--chip", "c3", "bad.bin"]), &rd3).is_err());
    }

    #[test]
    fn ptable_commands() {
        let mut files: HashMap<String, Vec<u8>> = HashMap::new();
        files.insert("p.csv".into(), b"nvs, data, nvs, , 24K\nota_0, app, ota_0, , 1M\n".to_vec());
        let rd = |p: &str| files.get(p).cloned().ok_or(format!("no file {p}"));
        let o = run(&s(&["ptable", "--csv", "p.csv", "-o", "p.bin", "--flash-size", "4MB"]), &rd).unwrap();
        assert_eq!(o.files[0].1.len(), partition::TABLE_BYTES);
        files.insert("p.bin".into(), o.files[0].1.clone());
        let rd2 = |p: &str| files.get(p).cloned().ok_or(format!("no file {p}"));
        let d = run(&s(&["dump", "p.bin", "--flash-size", "4MB"]), &rd2).unwrap();
        assert!(d.text.contains("ota_0"));
        assert!(run(&s(&["ptable", "--csv", "p.csv", "-o", "p.bin", "--flash-size", "1MB"]), &rd2).is_err()); // 1M app does not fit
        let l = run(&s(&["layout", "--flash-size", "8MB", "--app-size", "1500K"]), &rd2).unwrap();
        assert!(l.text.contains("pomelo"));
        assert!(run(&s(&["layout", "--flash-size", "1MB", "--app-size", "2MB"]), &rd2).is_err());
    }

    #[test]
    fn bad_usage_is_an_error_not_a_panic() {
        let rd = |_: &str| Err("nofile".to_string());
        for a in [vec![], s(&["image"]), s(&["image", "--chip"]), s(&["bogus"]), s(&["verify", "--chip", "c3"]), s(&["image", "--chip", "zz", "--elf", "x", "-o", "y"]), s(&["dump"])] {
            assert!(run(&a, &rd).is_err());
        }
    }
}
