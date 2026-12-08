//! A tiny hand-written ISO 9660 writer for shapes xorriso will not make.
#![allow(dead_code)]

pub fn both32(v: u32) -> [u8; 8] {
    let mut o = [0u8; 8];
    o[..4].copy_from_slice(&v.to_le_bytes());
    o[4..].copy_from_slice(&v.to_be_bytes());
    o
}
pub fn both16(v: u16) -> [u8; 4] {
    let mut o = [0u8; 4];
    o[..2].copy_from_slice(&v.to_le_bytes());
    o[2..].copy_from_slice(&v.to_be_bytes());
    o
}

pub struct R {
    pub name: Vec<u8>,
    pub flags: u8,
    pub lba: u32,
    pub len: u32,
    pub unit: u8,
    pub gap: u8,
    pub su: Vec<u8>,
}
impl R {
    pub fn file(name: &str, lba: u32, len: u32) -> R {
        R { name: name.as_bytes().to_vec(), flags: 0, lba, len, unit: 0, gap: 0, su: vec![] }
    }
    pub fn dir(name: &str, lba: u32, len: u32) -> R {
        R { name: name.as_bytes().to_vec(), flags: 2, lba, len, unit: 0, gap: 0, su: vec![] }
    }
    pub fn su(mut self, su: Vec<u8>) -> R {
        self.su = su;
        self
    }
    pub fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0u8; 33];
        b[2..10].copy_from_slice(&both32(self.lba));
        b[10..18].copy_from_slice(&both32(self.len));
        b[18..25].copy_from_slice(&[100, 6, 15, 12, 30, 45, 0]); // 2000-06-15 12:30:45 UTC
        b[25] = self.flags;
        b[26] = self.unit;
        b[27] = self.gap;
        b[28..32].copy_from_slice(&both16(1)[..4]);
        b[32] = self.name.len() as u8;
        b.extend_from_slice(&self.name);
        if self.name.len() % 2 == 0 {
            b.push(0);
        }
        b.extend_from_slice(&self.su);
        if b.len() % 2 == 1 {
            b.push(0);
        }
        b[0] = b.len() as u8;
        b
    }
}

/// A directory's data: ".", "..", then `recs`; records never cross a 2048-byte sector.
pub fn dir_data(self_lba: u32, self_len: u32, parent_lba: u32, parent_len: u32, dot_su: &[u8], recs: &[R]) -> Vec<u8> {
    let mut out = Vec::new();
    let push = |out: &mut Vec<u8>, r: &R| {
        let b = r.bytes();
        if out.len() % 2048 + b.len() > 2048 {
            out.resize(out.len().div_ceil(2048) * 2048, 0);
        }
        out.extend(b);
    };
    push(&mut out, &R { name: vec![0], flags: 2, lba: self_lba, len: self_len, unit: 0, gap: 0, su: dot_su.to_vec() });
    push(&mut out, &R { name: vec![1], flags: 2, lba: parent_lba, len: parent_len, unit: 0, gap: 0, su: vec![] });
    for r in recs {
        push(&mut out, r);
    }
    out.resize(out.len().div_ceil(2048) * 2048, 0);
    out
}

pub fn pvd(root: &R, nblocks: u32, bs: u16, label: &str) -> Vec<u8> {
    let mut s = vec![0u8; 2048];
    s[0] = 1;
    s[1..6].copy_from_slice(b"CD001");
    s[6] = 1;
    for (i, c) in s[40..72].iter_mut().enumerate() {
        *c = *label.as_bytes().get(i).unwrap_or(&b' ');
    }
    s[80..88].copy_from_slice(&both32(nblocks));
    s[128..132].copy_from_slice(&both16(bs));
    let mut r = root.bytes();
    r[32] = 1;
    r.truncate(34);
    r[0] = 34;
    s[156..190].copy_from_slice(&r);
    s[813..830].copy_from_slice(b"2000061512304500\0");
    s
}

pub fn terminator() -> Vec<u8> {
    let mut s = vec![0u8; 2048];
    s[0] = 255;
    s[1..6].copy_from_slice(b"CD001");
    s[6] = 1;
    s
}

/// Image head: sectors 16 (PVD) and 17 (terminator), then `blobs` at the given byte offsets.
pub fn image(pvd: Vec<u8>, blobs: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut img = vec![0u8; 0x8000];
    img.extend(pvd);
    img.extend(terminator());
    for (off, b) in blobs {
        let end = *off as usize + b.len();
        if img.len() < end {
            img.resize(end, 0);
        }
        img[*off as usize..end].copy_from_slice(b);
    }
    let l = img.len().div_ceil(2048) * 2048;
    img.resize(l, 0);
    img
}

// Rock Ridge entries
pub fn sp() -> Vec<u8> {
    vec![b'S', b'P', 7, 1, 0xbe, 0xef, 0]
}
pub fn nm(name: &str, flags: u8) -> Vec<u8> {
    let mut v = vec![b'N', b'M', (5 + name.len()) as u8, 1, flags];
    v.extend(name.as_bytes());
    v
}
pub fn px(mode: u32, nlink: u32, uid: u32, gid: u32) -> Vec<u8> {
    let mut v = vec![b'P', b'X', 36, 1];
    for x in [mode, nlink, uid, gid] {
        v.extend(both32(x));
    }
    v
}
pub fn cl(lba: u32) -> Vec<u8> {
    let mut v = vec![b'C', b'L', 12, 1];
    v.extend(both32(lba));
    v
}
pub fn re() -> Vec<u8> {
    vec![b'R', b'E', 4, 1]
}
pub fn ce(lba: u32, off: u32, len: u32) -> Vec<u8> {
    let mut v = vec![b'C', b'E', 28, 1];
    for x in [lba, off, len] {
        v.extend(both32(x));
    }
    v
}
/// An SL entry with the given (flags, content) components.
pub fn sl(flags: u8, comps: &[(u8, &str)]) -> Vec<u8> {
    let mut body = vec![flags];
    for (f, c) in comps {
        body.push(*f);
        body.push(c.len() as u8);
        body.extend(c.as_bytes());
    }
    let mut v = vec![b'S', b'L', (4 + body.len()) as u8, 1];
    v.extend(body);
    v
}
