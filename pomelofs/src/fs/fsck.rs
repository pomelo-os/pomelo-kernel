// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Consistency check: recomputes every reference count from the trees and
//! compares it with the stored table, then checks the file-system structure
//! (links, directory entries, orphans, change index) of every subvolume that
//! can be read.

use super::*;
use crate::run::{Ext, Run};
use crate::tree::Child;

#[derive(Default, Debug)]
pub struct Report {
    pub errors: Vec<String>,
    pub inodes: u64,
    pub blocks_referenced: u64,
    pub skipped_locked: Vec<u64>,
    /// Tags of blocks no file of the subvolume uses (left over after sharing with a snapshot; not an error).
    pub stale_tags: u64,
}

impl Report {
    pub fn clean(&self) -> bool {
        self.errors.is_empty()
    }
    fn err(&mut self, msg: String) {
        if self.errors.len() < 200 {
            self.errors.push(msg);
        }
    }
}

impl<D: BlockIo> Fs<D> {
    /// Check the committed state of the whole file system.
    pub fn fsck(&mut self) -> Result<Report> {
        if !self.failed {
            self.changed = true;
            self.commit()?;
        }
        let mut rep = Report::default();
        let mut refs: BTreeMap<u64, u64> = BTreeMap::new();
        // Root tree and everything it points to.
        let root = self.root_tree.clone();
        let mut sub_roots: Vec<(u64, BlockPtr)> = Vec::new();
        self.count_tree(&root, None, &mut refs, &mut rep, &mut |k, v| {
            if k.typ == T_SUBVOL && v.len() >= PTR_LEN {
                sub_roots.push((k.obj, BlockPtr::decode(v)));
            }
        })?;
        let ids: Vec<u64> = sub_roots.iter().map(|(i, _)| *i).collect();
        let mut locked = false;
        for (id, ptr) in sub_roots {
            self.load_sub(id)?;
            let (key, enc) = {
                let s = self.subs.get(&id).ok_or(Error::NotFound)?;
                (s.key, s.encrypted())
            };
            if enc && key.is_none() {
                rep.skipped_locked.push(id);
                locked = true;
                continue;
            }
            self.count_tree(&Root::Disk(ptr), key.as_ref(), &mut refs, &mut rep, &mut |_, _| {})?;
            self.check_sub(id, &mut rep)?;
        }
        let _ = ids;
        rep.blocks_referenced = refs.len() as u64;
        for b in self.st.alloc.first_data..self.sb.nblocks {
            let (stored, expected) = (self.st.alloc.count(b) as u64, refs.get(&b).copied().unwrap_or(0));
            if stored == u16::MAX as u64 {
                continue;
            }
            if expected > stored || (!locked && expected != stored) {
                rep.err(alloc::format!("block {b}: stored count {stored}, found {expected} reference(s)"));
            }
        }
        Ok(rep)
    }

    /// Count references made by the tree rooted at `root` (once per edge) and
    /// by the data pointers in its leaves; `on_item` sees every item once per
    /// physical leaf.
    fn count_tree(
        &mut self,
        root: &Root,
        key: Option<&Key>,
        refs: &mut BTreeMap<u64, u64>,
        rep: &mut Report,
        on_item: &mut dyn FnMut(&K, &[u8]),
    ) -> Result<()> {
        let Root::Disk(p) = root else { return Ok(()) };
        self.count_node(p, key, refs, rep, on_item)
    }

    fn count_node(
        &mut self,
        ptr: &BlockPtr,
        key: Option<&Key>,
        refs: &mut BTreeMap<u64, u64>,
        rep: &mut Report,
        on_item: &mut dyn FnMut(&K, &[u8]),
    ) -> Result<()> {
        let n = refs.entry(ptr.block).or_insert(0);
        *n += 1;
        if *n > 1 {
            return Ok(()); // everything below was counted through the first edge
        }
        let node = match self.st.load(ptr, key) {
            Ok(n) => n,
            Err(e) => {
                rep.err(alloc::format!("block {}: unreadable ({e:?})", ptr.block));
                return Ok(());
            }
        };
        if node.leaf {
            for (k, v) in node.keys.iter().zip(&node.vals) {
                on_item(k, v);
                if k.typ == T_DATA {
                    match crate::tree::item_blocks(k, v) {
                        Ok(blocks) => {
                            for b in blocks {
                                *refs.entry(b).or_insert(0) += 1;
                            }
                        }
                        Err(_) => rep.err(alloc::format!("block {}: damaged data run for inode {}", ptr.block, k.obj)),
                    }
                }
            }
        } else {
            for c in node.kids.iter() {
                if let Child::Disk(p) = c {
                    self.count_node(p, key, refs, rep, on_item)?;
                }
            }
        }
        Ok(())
    }

    fn check_sub(&mut self, id: u64, rep: &mut Report) -> Result<()> {
        let (root, key) = {
            let s = self.subs.get(&id).ok_or(Error::NotFound)?;
            (s.root.clone(), s.key)
        };
        let items = self.st.range(&root, &K::MIN, &K::MAX, usize::MAX, key.as_ref())?;
        let mut inodes: BTreeMap<u64, Inode> = BTreeMap::new();
        let mut links: BTreeMap<u64, u32> = BTreeMap::new();
        let mut subdirs: BTreeMap<u64, u32> = BTreeMap::new();
        let mut entries: BTreeMap<u64, u64> = BTreeMap::new();
        let mut orphans: Vec<u64> = Vec::new();
        let mut changes: Vec<(u64, u64, bool)> = Vec::new();
        let mut data_end: BTreeMap<u64, u64> = BTreeMap::new();
        let mut dirents: Vec<(u64, u64, u8, String)> = Vec::new();
        let mut runs: Vec<(u64, u64, u64)> = Vec::new();
        let mut used: Vec<(u64, u64)> = Vec::new();
        let mut tagged: Vec<(u64, u64)> = Vec::new();
        let dirkey_ok = true;
        let _ = dirkey_ok;
        for (k, v) in &items {
            match k.typ {
                T_INODE => match Inode::decode(v) {
                    Ok(i) => {
                        inodes.insert(k.obj, i);
                    }
                    Err(_) => rep.err(alloc::format!("sub {id}: inode {} damaged", k.obj)),
                },
                T_DIRENT => match Self::parse_group(v) {
                    Ok(g) => {
                        for (ino, kind, name) in g {
                            dirents.push((k.obj, ino, kind, name));
                        }
                    }
                    Err(_) => rep.err(alloc::format!("sub {id}: directory {} has a damaged entry", k.obj)),
                },
                T_DATA => match Ext::decode(v) {
                    Ok(x) => {
                        let e = data_end.entry(k.obj).or_insert(0);
                        *e = (*e).max(k.off + x.n);
                        runs.push((k.obj, k.off, x.n));
                        used.push((x.disk, x.disk + x.n));
                    }
                    Err(_) => rep.err(alloc::format!("sub {id}: inode {} has a damaged extent", k.obj)),
                },
                T_TAG if k.obj == TAG_OBJ => match Run::decode(k.off, v) {
                    Ok(r) => tagged.push((k.off, k.off + r.len() as u64)),
                    Err(_) => rep.err(alloc::format!("sub {id}: damaged tag run at block {}", k.off)),
                },
                T_ORPHAN => orphans.push(k.obj),
                T_CHANGE => changes.push((k.obj, k.off, !v.is_empty())),
                _ => {}
            }
        }
        for w in runs.windows(2) {
            if w[0].0 == w[1].0 && w[0].1 + w[0].2 > w[1].1 {
                rep.err(alloc::format!("sub {id}: inode {} has overlapping data runs", w[0].0));
            }
        }
        // Tag runs must not overlap, every block of an extent needs a tag, and
        // tags without an extent are counted.
        for w in tagged.windows(2) {
            if w[0].1 > w[1].0 {
                rep.err(alloc::format!("sub {id}: overlapping tag runs at block {}", w[1].0));
            }
        }
        let has_tag = |b: u64| {
            let i = tagged.partition_point(|r| r.0 <= b);
            i > 0 && b < tagged[i - 1].1
        };
        let mut used_blocks: alloc::collections::BTreeSet<u64> = alloc::collections::BTreeSet::new();
        for (from, to) in &used {
            for b in *from..*to {
                used_blocks.insert(b);
                if !has_tag(b) {
                    rep.err(alloc::format!("sub {id}: block {b} is file data but has no tag"));
                }
            }
        }
        for (from, to) in &tagged {
            rep.stale_tags += (*from..*to).filter(|b| !used_blocks.contains(b)).count() as u64;
        }
        rep.inodes += inodes.len() as u64;
        match inodes.get(&ROOT_INO) {
            Some(r) if r.is_dir() => {}
            _ => rep.err(alloc::format!("sub {id}: no root directory")),
        }
        for (dir, ino, kind, name) in &dirents {
            match inodes.get(ino) {
                None => rep.err(alloc::format!("sub {id}: entry {name:?} in {dir} points to missing inode {ino}")),
                Some(i) => {
                    if (i.mode >> 12) as u8 != *kind {
                        rep.err(alloc::format!("sub {id}: entry {name:?} has the wrong type"));
                    }
                    *links.entry(*ino).or_insert(0) += 1;
                    if i.is_dir() {
                        *subdirs.entry(*dir).or_insert(0) += 1;
                    }
                }
            }
            match inodes.get(dir) {
                Some(d) if d.is_dir() => *entries.entry(*dir).or_insert(0) += 1,
                _ => rep.err(alloc::format!("sub {id}: entries in {dir}, which is not a directory")),
            }
        }
        for (ino, i) in &inodes {
            let named = links.get(ino).copied().unwrap_or(0);
            if i.is_dir() {
                let want = if *ino == ROOT_INO || named > 0 { 2 + subdirs.get(ino).copied().unwrap_or(0) } else { 0 };
                if i.nlink != want {
                    rep.err(alloc::format!("sub {id}: directory {ino} has nlink {}, expected {want}", i.nlink));
                }
                if i.size != entries.get(ino).copied().unwrap_or(0) {
                    rep.err(alloc::format!("sub {id}: directory {ino} size {} but {} entries", i.size, entries.get(ino).copied().unwrap_or(0)));
                }
            } else {
                if i.nlink != named {
                    rep.err(alloc::format!("sub {id}: inode {ino} has nlink {}, but {named} name(s)", i.nlink));
                }
                if let Some(&end) = data_end.get(ino) {
                    if end > i.size.div_ceil(BS as u64) {
                        rep.err(alloc::format!("sub {id}: inode {ino} has data beyond its size"));
                    }
                }
            }
            if i.nlink == 0 && *ino != ROOT_INO && !orphans.contains(ino) {
                rep.err(alloc::format!("sub {id}: inode {ino} has no names and is not on the orphan list"));
            }
            if i.changed_gen != 0 && !changes.iter().any(|(g, n, _)| *g == i.changed_gen && n == ino) {
                rep.err(alloc::format!("sub {id}: inode {ino} is missing from the change index"));
            }
        }
        for o in &orphans {
            if inodes.get(o).is_none_or(|i| i.nlink != 0) {
                rep.err(alloc::format!("sub {id}: orphan list names inode {o}, which is not an orphan"));
            }
        }
        for ino in data_end.keys() {
            if !inodes.contains_key(ino) {
                rep.err(alloc::format!("sub {id}: data for missing inode {ino}"));
            }
        }
        for (g, ino, deleted) in &changes {
            if !deleted && inodes.get(ino).is_none_or(|i| i.changed_gen != *g) {
                rep.err(alloc::format!("sub {id}: stale change index entry ({g}, {ino})"));
            }
        }
        Ok(())
    }
}
