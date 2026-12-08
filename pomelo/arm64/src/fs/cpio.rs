// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Initramfs: unpack a cpio "newc" archive (what QEMU `-initrd` delivers) into the root ramfs.

use super::*;

fn hex(b: &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for &c in b {
        v = v << 4 | (c as char).to_digit(16)? as u64;
    }
    Some(v)
}

/// Make every directory of `path` (like mkdir -p); returns the last one.
fn mkdirs(root: &Arc<Inode>, path: &str) -> Result<Arc<Inode>, Errno> {
    let mut cur = root.clone();
    for c in path.split('/').filter(|c| !c.is_empty() && *c != ".") {
        cur = match cur.child(c)? {
            Some(n) => n,
            None => {
                let d = Inode::new_dir(0o755);
                cur.add_child(c, d.clone())?;
                d
            }
        };
    }
    Ok(cur)
}

/// Returns (entries, bytes of file data) on success.
pub fn unpack(root: &Arc<Inode>, data: &[u8]) -> Result<(usize, u64), &'static str> {
    let mut off = 0usize;
    let mut entries = 0;
    let mut bytes = 0u64;
    let mut links: BTreeMap<(u64, u64, u64), Arc<Inode>> = BTreeMap::new();
    loop {
        if off + 110 > data.len() {
            return Err("cpio: truncated header");
        }
        let h = &data[off..off + 110];
        if &h[0..6] != b"070701" && &h[0..6] != b"070702" {
            return Err("cpio: bad magic");
        }
        let f = |i: usize| hex(&h[6 + i * 8..14 + i * 8]).ok_or("cpio: bad number");
        let (ino, mode, uid, gid, nlink, mtime, size, dmaj, dmin, rmaj, rmin, namesize) =
            (f(0)?, f(1)? as u32, f(2)? as u32, f(3)? as u32, f(4)? as u32, f(5)?, f(6)? as usize, f(7)?, f(8)?, f(9)?, f(10)?, f(11)? as usize);
        let name_off = off + 110;
        if namesize == 0 || name_off + namesize > data.len() {
            return Err("cpio: bad name");
        }
        let name = core::str::from_utf8(&data[name_off..name_off + namesize - 1]).map_err(|_| "cpio: name is not UTF-8")?;
        let data_off = (name_off + namesize + 3) & !3;
        if data_off + size > data.len() {
            return Err("cpio: truncated data");
        }
        let body = &data[data_off..data_off + size];
        off = (data_off + size + 3) & !3;
        if name == "TRAILER!!!" {
            // Several archives one after the other (a boot loader that concatenates `initrd` files): go on at the next header.
            while off < data.len() && data[off] == 0 {
                off += 1;
            }
            if off + 6 <= data.len() && &data[off..off + 5] == b"07070" {
                continue;
            }
            return Ok((entries, bytes));
        }
        let name = name.trim_start_matches("./").trim_start_matches('/');
        if name.is_empty() || name == "." {
            continue;
        }
        let (dir, base) = match name.rfind('/') {
            Some(i) => (&name[..i], &name[i + 1..]),
            None => ("", name),
        };
        let parent = mkdirs(root, dir).map_err(|_| "cpio: cannot create directory")?;
        let perm = mode & 0o7777;
        let inode = match mode & S_IFMT {
            S_IFDIR => {
                if let Ok(Some(existing)) = parent.child(base) {
                    existing.mode.store(S_IFDIR | perm, Ordering::Relaxed);
                    entries += 1;
                    continue;
                }
                Inode::new_dir(perm)
            }
            S_IFREG => {
                if nlink > 1 {
                    if let Some(l) = links.get(&(dmaj, dmin, ino)) {
                        if size == 0 {
                            let _ = parent.add_child(base, l.clone());
                            l.nlink.fetch_add(1, Ordering::Relaxed);
                            entries += 1;
                            continue;
                        }
                    }
                }
                let i = Inode::new_file(perm);
                if size > 0 {
                    i.write_at(0, body).map_err(|_| "cpio: out of memory")?;
                    bytes += size as u64;
                }
                if nlink > 1 {
                    links.insert((dmaj, dmin, ino), i.clone());
                }
                i
            }
            S_IFLNK => Inode::new_symlink(core::str::from_utf8(body).map_err(|_| "cpio: bad symlink")?),
            S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK => {
                let _ = (rmaj, rmin);
                continue; // device nodes come from devfs
            }
            _ => continue,
        };
        inode.uid.store(uid, Ordering::Relaxed);
        inode.gid.store(gid, Ordering::Relaxed);
        inode.mtime.store(mtime, Ordering::Relaxed);
        if parent.child(base).ok().flatten().is_some() {
            let _ = parent.remove_child(base, inode.is_dir());
        }
        parent.add_child(base, inode).map_err(|_| "cpio: cannot add entry")?;
        entries += 1;
    }
}
