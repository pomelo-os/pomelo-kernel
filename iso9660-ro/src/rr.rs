//! SUSP / Rock Ridge system-use entries: SP, CE, ST, NM, PX, SL, TF, PN, CL, RE, SF (others are skipped).

use crate::{Error, Kind, Node, ReadAt, Result, Volume, le32, time7, time17};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

const MAX_CE: usize = 32;
const MAX_CE_BYTES: u32 = 65536;
const MAX_NAME: usize = 255;
const MAX_TARGET: usize = 4095;

#[derive(Default)]
pub(crate) struct Attrs {
    pub name: Option<Vec<u8>>,
    px: Option<[u32; 5]>, // mode, nlink, uid, gid, serial
    target: Option<Vec<u8>>,
    sl_open: bool,
    sl_overflow: bool,
    mtime: Option<i64>,
    atime: Option<i64>,
    ctime: Option<i64>,
    rdev: Option<u64>,
    pub child_link: Option<u32>,
    pub relocated: bool,
    sparse: bool,
}

/// Collect the attributes from a system-use area and the continuation areas it points to.
pub(crate) fn parse<D: ReadAt>(v: &Volume<D>, su: &[u8]) -> Result<Attrs> {
    let mut a = Attrs::default();
    let mut ce = a.scan(su);
    let mut n = 0;
    while let Some((blk, off, len)) = ce {
        n += 1;
        if n > MAX_CE || len > MAX_CE_BYTES {
            return Err(Error::Corrupt("continuation chain too long"));
        }
        let at = (blk as u64) * v.bsize + off as u64;
        if at.checked_add(len as u64).is_none_or(|e| e > v.len) {
            return Err(Error::Corrupt("continuation area beyond the medium"));
        }
        let left = v.ce_budget.load(Ordering::Relaxed);
        if (len as u64) > left {
            return Err(Error::Corrupt("continuation area budget exhausted"));
        }
        v.ce_budget.store(left - len as u64, Ordering::Relaxed);
        let mut b = alloc::vec![0u8; len as usize];
        v.dev_read(at, &mut b)?;
        ce = a.scan(&b);
    }
    Ok(a)
}

impl Attrs {
    /// Process one area; returns the continuation (block, offset, length) if it ends in a CE entry.
    fn scan(&mut self, area: &[u8]) -> Option<(u32, u32, u32)> {
        let mut p = 0usize;
        while p + 4 <= area.len() {
            let l = area[p + 2] as usize;
            if l < 4 || p + l > area.len() {
                break;
            }
            let d = &area[p..p + l];
            p += l;
            match &d[0..2] {
                b"ST" => return None,
                b"CE" if l >= 28 => return Some((le32(d, 4), le32(d, 12), le32(d, 20))),
                b"NM" if l >= 5 => {
                    if d[4] & 6 == 0 {
                        let name = self.name.get_or_insert_with(Vec::new);
                        let room = MAX_NAME.saturating_sub(name.len());
                        name.extend_from_slice(&d[5..l.min(5 + room)]);
                    }
                }
                b"PX" if l >= 36 => self.px = Some([le32(d, 4), le32(d, 12), le32(d, 20), le32(d, 28), if l >= 44 { le32(d, 36) } else { 0 }]),
                b"SL" if l >= 5 => self.symlink(&d[5..]),
                b"TF" if l >= 5 => self.times(d[4], &d[5..]),
                b"PN" if l >= 20 => self.rdev = Some(((le32(d, 4) as u64) << 32) | le32(d, 12) as u64),
                b"CL" if l >= 12 => self.child_link = Some(le32(d, 4)),
                b"RE" => self.relocated = true,
                b"SF" => self.sparse = true,
                _ => {}
            }
        }
        None
    }

    fn symlink(&mut self, mut comps: &[u8]) {
        let t = self.target.get_or_insert_with(Vec::new);
        while comps.len() >= 2 {
            let (cf, cl) = (comps[0], comps[1] as usize);
            if 2 + cl > comps.len() {
                break;
            }
            let content = &comps[2..2 + cl];
            comps = &comps[2 + cl..];
            let sep = |t: &mut Vec<u8>| {
                if !t.is_empty() && t.last() != Some(&b'/') {
                    t.push(b'/');
                }
            };
            if cf & 8 != 0 {
                t.push(b'/');
                self.sl_open = false;
                continue;
            }
            if !self.sl_open {
                sep(t);
            }
            if cf & 4 != 0 {
                t.extend_from_slice(b"..");
            } else if cf & 2 != 0 {
                t.push(b'.');
            } else {
                t.extend_from_slice(content);
            }
            self.sl_open = cf & 1 != 0;
            if t.len() > MAX_TARGET {
                self.sl_overflow = true;
                t.truncate(MAX_TARGET);
                return;
            }
        }
    }

    fn times(&mut self, flags: u8, mut b: &[u8]) {
        let n = if flags & 0x80 != 0 { 17 } else { 7 };
        for bit in 0..7 {
            if flags & (1 << bit) == 0 {
                continue;
            }
            if b.len() < n {
                return;
            }
            let t = if n == 17 { time17(&b[..17]) } else { time7(&b[..7]) };
            b = &b[n..];
            match bit {
                1 => self.mtime = Some(t),
                2 => self.atime = Some(t),
                3 => self.ctime = Some(t),
                _ => {}
            }
        }
    }
}

/// Fold the attributes into `node`.  `root`: only owner, mode and times (the root stays a directory).
pub(crate) fn apply(node: &mut Node, a: &Attrs, root: bool) -> Result<()> {
    if let Some(px) = a.px {
        node.mode = px[0] & 0o7777;
        node.nlink = px[1].max(1);
        node.uid = px[2];
        node.gid = px[3];
        node.serial = px[4] as u64;
        if !root && node.kind != Kind::Dir {
            node.kind = match px[0] & 0o170000 {
                0o120000 => Kind::Symlink,
                0o020000 => Kind::CharDev,
                0o060000 => Kind::BlockDev,
                0o010000 => Kind::Fifo,
                0o140000 => Kind::Socket,
                _ => Kind::File,
            };
        }
    } else if !root && node.kind == Kind::File && a.target.is_some() {
        node.kind = Kind::Symlink;
    }
    if node.kind == Kind::Symlink {
        if a.sl_overflow {
            return Err(Error::Corrupt("symlink target too long"));
        }
        let t = a.target.clone().filter(|t| !t.is_empty() && !t.contains(&0)).ok_or(Error::Corrupt("symlink without target"))?;
        let t = String::from_utf8(t).map_err(|_| Error::Corrupt("symlink target is not UTF-8"))?;
        node.size = t.len() as u64;
        node.target = Some(t);
    }
    if let Some(t) = a.mtime {
        node.mtime = t;
        node.atime = t;
        node.ctime = t;
    }
    if let Some(t) = a.atime {
        node.atime = t;
    }
    if let Some(t) = a.ctime {
        node.ctime = t;
    }
    if let Some(r) = a.rdev {
        node.rdev = r;
    }
    if a.sparse && !root {
        node.unsupported = Some("sparse file (SF) is not supported");
    }
    Ok(())
}
