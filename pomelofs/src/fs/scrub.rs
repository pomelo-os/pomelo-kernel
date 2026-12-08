// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Online scrub: reads every block that the committed trees reference (metadata by a consistency check, file data
//! block by block) and verifies it against its tag.  Silent damage (bit rot, misdirected or lost writes) is found
//! before a program trips over it.  The scrub is incremental: [`Fs::scrub_step`] checks at most `budget` blocks and
//! remembers where it stopped, so the caller can spread the work out (rate limit) and keep the volume usable.
//! It only reads: nothing is repaired (there is no second copy to repair from; see docs/perf-notes.md, section H).

use super::*;
use crate::run::Ext;

/// What a scrub has found so far.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct ScrubStatus {
    pub running: bool,
    pub finished: bool,
    /// Data blocks verified so far.
    pub data_blocks: u64,
    /// Blocks whose tag did not match (or that could not be read).
    pub bad_blocks: u64,
    /// Problems the consistency check found in the metadata.
    pub meta_errors: u64,
    /// Subvolumes that could not be checked because their key is not available.
    pub skipped_locked: u64,
    /// The first few problems, for the log: "sub S inode I file block B: reason".
    pub first_errors: Vec<String>,
}

pub(crate) struct ScrubState {
    subs: Vec<u64>,
    idx: usize,
    cursor: K,
    pub status: ScrubStatus,
}

const MAX_MESSAGES: usize = 16;

impl<D: BlockIo> Fs<D> {
    /// Start a scrub (forgets any earlier one).  The metadata check runs now; data follows in steps.
    pub fn scrub_start(&mut self) -> Result<()> {
        let mut st = ScrubStatus { running: true, ..ScrubStatus::default() };
        let rep = self.fsck()?;
        st.meta_errors = rep.errors.len() as u64;
        st.skipped_locked = rep.skipped_locked.len() as u64;
        for e in rep.errors.iter().take(MAX_MESSAGES) {
            st.first_errors.push(e.clone());
        }
        let subs: Vec<u64> = self.list_subvolumes()?.into_iter().filter(|s| !s.encrypted || self.subs.get(&s.id).is_some_and(|x| x.key.is_some())).map(|s| s.id).collect();
        self.scrub = Some(ScrubState { subs, idx: 0, cursor: K::MIN, status: st });
        Ok(())
    }

    pub fn scrub_status(&self) -> ScrubStatus {
        self.scrub.as_ref().map(|s| s.status.clone()).unwrap_or_default()
    }

    /// Verify up to `budget` more data blocks.  Returns the status; `finished` is set when nothing is left.
    pub fn scrub_step(&mut self, budget: u64) -> Result<ScrubStatus> {
        let Some(mut st) = self.scrub.take() else {
            return Err(Error::Invalid);
        };
        let r = self.scrub_run(&mut st, budget);
        let out = st.status.clone();
        self.scrub = Some(st);
        r?;
        Ok(out)
    }

    fn scrub_run(&mut self, st: &mut ScrubState, budget: u64) -> Result<()> {
        let mut left = budget.max(1);
        while left > 0 {
            let Some(&id) = st.subs.get(st.idx) else {
                st.status.running = false;
                st.status.finished = true;
                return Ok(());
            };
            let (root, key) = {
                self.load_sub(id)?;
                let s = self.subs.get(&id).ok_or(Error::NotFound)?;
                (s.root.clone(), s.key)
            };
            // A bounded number of items per round; data items are verified extent by extent.
            let items = self.st.range(&root, &st.cursor, &K::MAX, 256, key.as_ref())?;
            if items.is_empty() {
                st.idx += 1;
                st.cursor = K::MIN;
                continue;
            }
            for (k, v) in &items {
                st.cursor = K { obj: k.obj, typ: k.typ, off: k.off.wrapping_add(1) };
                if k.off == u64::MAX {
                    st.cursor = K { obj: k.obj, typ: k.typ.wrapping_add(1), off: 0 };
                    if k.typ == u8::MAX {
                        st.cursor = K { obj: k.obj.wrapping_add(1), typ: 0, off: 0 };
                    }
                }
                if k.typ != T_DATA {
                    continue;
                }
                let Ok(e) = Ext::decode(v) else {
                    st.status.meta_errors += 1;
                    continue;
                };
                let n = self.scrub_extent(id, k.obj, k.off, &e, key.as_ref(), &mut st.status)?;
                left = left.saturating_sub(n);
                if left == 0 {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Verify the blocks of one extent: in runs of up to 256 blocks (one device request each); a run that fails is
    /// re-read block by block to find the damaged ones.
    fn scrub_extent(&mut self, sub: u64, ino: u64, file_blk: u64, e: &Ext, key: Option<&Key>, st: &mut ScrubStatus) -> Result<u64> {
        let mut done = 0;
        while done < e.n {
            let n = (e.n - done).min(256);
            let ptrs = match self.tags_get_for_scrub(sub, e.disk + done, n) {
                Ok(p) => p,
                Err(_) => {
                    st.bad_blocks += n;
                    note(st, alloc::format!("sub {sub} inode {ino} file block {}: no tags", file_blk + done));
                    done += n;
                    continue;
                }
            };
            let mut buf = alloc::vec![0u8; n as usize * BS];
            if self.st.read_data(key, &ptrs, &mut buf).is_err() {
                for (i, p) in ptrs.iter().enumerate() {
                    let mut one = [0u8; BS];
                    if self.st.read_data(key, core::slice::from_ref(p), &mut one).is_err() {
                        st.bad_blocks += 1;
                        note(st, alloc::format!("sub {sub} inode {ino} file block {}: disk block {} fails its tag", file_blk + done + i as u64, p.block));
                    } else {
                        st.data_blocks += 1;
                    }
                }
            } else {
                st.data_blocks += n;
            }
            done += n;
        }
        Ok(e.n)
    }

    fn tags_get_for_scrub(&mut self, sub: u64, start: u64, n: u64) -> Result<Vec<BlockPtr>> {
        self.load_sub(sub)?;
        let s = self.subs.remove(&sub).ok_or(Error::NotFound)?;
        let r = self.tags_get(&s, start, n);
        self.subs.insert(sub, s);
        r
    }
}

fn note(st: &mut ScrubStatus, msg: String) {
    if st.first_errors.len() < MAX_MESSAGES {
        st.first_errors.push(msg);
    }
}
