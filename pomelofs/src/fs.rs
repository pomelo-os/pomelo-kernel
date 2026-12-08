// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The file system proper: superblock, subvolumes, inodes, directories, file
//! data, snapshots, rollback, reflinks and the change index.
//!
//! All state changes accumulate in memory and reach the disk in one atomic
//! [`Fs::commit`]: dirty tree nodes are written to free blocks, the changed
//! parts of the reference-count table go to the non-current copy, both are
//! flushed, and only then a new superblock (alternating between two slots) makes
//! the new state current.  A crash at any point leaves the previous commit
//! intact.

use crate::alloc_map::AllocMap;
use crate::block::{self, BlockPtr, Key, PTR_LEN};
use crate::crypto::{aead, crc32c, kdf, sha256, wipe};
use crate::disk::{BS, BlockIo};
use crate::error::{Error, Result};
use crate::guard::{BUMP_INTERVAL, KeyStore, RollbackGuard};
use crate::run::{Ext, MAX_EXT, MAX_RUN, MAX_TAG_RUN, Run};
use crate::tree::{K, Root, Store, T_DATA, T_SUBVOL};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub const T_INODE: u8 = 1;
/// Tag runs: key (TAG_OBJ, T_TAG, first disk block).
pub const T_TAG: u8 = 4;
pub const TAG_OBJ: u64 = u64::MAX - 1;
pub const T_DIRENT: u8 = 2;
pub const T_CHANGE: u8 = 5;
pub const T_ORPHAN: u8 = 6;
pub const T_META: u8 = 7;
/// Root tree: a key sealed to the machine (value = opaque blob), per subvolume.
pub const T_KEYBLOB: u8 = 17;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

pub const ROOT_INO: u64 = 1;
/// Inode attribute flags (the Linux values of FS_IMMUTABLE_FL and FS_APPEND_FL).  They live in the upper half of
/// the inode's `rdev` word, which regular files, directories and symlinks do not use: images made before the
/// flags existed read as "no flags", and a kernel that does not know them keeps them when it rewrites the inode.
pub const FL_IMMUTABLE: u32 = 0x10;
pub const FL_APPEND: u32 = 0x20;
pub const DEFAULT_SUBVOL: u64 = 1;
pub const MAX_NAME: usize = 255;
pub const MAX_FILE: u64 = 1 << 44;
const RESERVE: u64 = 64;
const MAX_SLOTS: usize = 4;
const FLAG_READONLY: u32 = 1;
const FLAG_ENCRYPTED: u32 = 2;

pub trait Rng: Send {
    fn fill(&mut self, buf: &mut [u8]);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Inode {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub size: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub changed_gen: u64,
    pub rdev: u64,
}

impl Inode {
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }

    /// `FL_IMMUTABLE` / `FL_APPEND`.
    pub fn attr_flags(&self) -> u32 {
        (self.rdev >> 32) as u32 & (FL_IMMUTABLE | FL_APPEND)
    }

    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(72);
        for x in [self.mode, self.uid, self.gid, self.nlink] {
            v.extend_from_slice(&x.to_le_bytes());
        }
        for x in [self.size, self.atime, self.mtime, self.ctime, self.changed_gen, self.rdev] {
            v.extend_from_slice(&x.to_le_bytes());
        }
        v
    }

    fn decode(b: &[u8]) -> Result<Inode> {
        if b.len() != 64 {
            return Err(Error::Corrupt);
        }
        let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        Ok(Inode {
            mode: u32_at(0),
            uid: u32_at(4),
            gid: u32_at(8),
            nlink: u32_at(12),
            size: u64_at(16),
            atime: u64_at(24),
            mtime: u64_at(32),
            ctime: u64_at(40),
            changed_gen: u64_at(48),
            rdev: u64_at(56),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEnt {
    pub ino: u64,
    /// `mode >> 12` of the target.
    pub kind: u8,
    pub name: String,
    /// Resume cookie: pass to `readdir` to continue after this entry's group.
    pub cookie: u64,
}

#[derive(Clone, Debug)]
pub struct SubInfo {
    pub id: u64,
    pub name: String,
    pub parent: u64,
    pub created_gen: u64,
    pub readonly: bool,
    pub encrypted: bool,
    pub unlocked: bool,
}

#[derive(Clone, Copy)]
struct Slot {
    salt: [u8; 16],
    iters: u32,
    nonce: [u8; 12],
    wrapped: [u8; 32],
    tag: [u8; 16],
}

impl Slot {
    const LEN: usize = 80;
    const EMPTY: Slot = Slot { salt: [0; 16], iters: 0, nonce: [0; 12], wrapped: [0; 32], tag: [0; 16] };

    fn used(&self) -> bool {
        self.iters != 0
    }

    fn encode(&self, out: &mut [u8]) {
        out[..16].copy_from_slice(&self.salt);
        out[16..20].copy_from_slice(&self.iters.to_le_bytes());
        out[20..32].copy_from_slice(&self.nonce);
        out[32..64].copy_from_slice(&self.wrapped);
        out[64..80].copy_from_slice(&self.tag);
    }

    fn decode(b: &[u8]) -> Slot {
        Slot {
            salt: b[..16].try_into().unwrap(),
            iters: u32::from_le_bytes(b[16..20].try_into().unwrap()),
            nonce: b[20..32].try_into().unwrap(),
            wrapped: b[32..64].try_into().unwrap(),
            tag: b[64..80].try_into().unwrap(),
        }
    }
}

const SLOT_AAD: &[u8] = b"pomelofs-keyslot-v1";

fn wrap_key(master: &Key, pass: &[u8], iters: u32, rng: &mut dyn Rng) -> Slot {
    let mut s = Slot { iters, ..Slot::EMPTY };
    rng.fill(&mut s.salt);
    rng.fill(&mut s.nonce);
    let mut kek = [0u8; 32];
    kdf::pbkdf2(pass, &s.salt, iters, &mut kek);
    s.wrapped = *master;
    s.tag = aead::seal(&kek, &s.nonce, SLOT_AAD, &mut s.wrapped);
    wipe(&mut kek);
    s
}

fn unwrap_key(slot: &Slot, pass: &[u8]) -> Option<Key> {
    let mut kek = [0u8; 32];
    kdf::pbkdf2(pass, &slot.salt, slot.iters, &mut kek);
    let mut k = slot.wrapped;
    let ok = aead::open(&kek, &slot.nonce, SLOT_AAD, &mut k, &slot.tag);
    wipe(&mut kek);
    if ok { Some(k) } else { None }
}

#[derive(Clone)]
struct SubRec {
    id: u64,
    flags: u32,
    parent: u64,
    created_gen: u64,
    dirkey: [u8; 16],
    name: String,
    slots: [Slot; MAX_SLOTS],
}

impl SubRec {
    fn encode(&self, root: &BlockPtr) -> Vec<u8> {
        let mut v = alloc::vec![0u8; 144 + MAX_SLOTS * Slot::LEN];
        root.encode(&mut v[..PTR_LEN]);
        v[36..40].copy_from_slice(&self.flags.to_le_bytes());
        v[40..48].copy_from_slice(&self.parent.to_le_bytes());
        v[48..56].copy_from_slice(&self.created_gen.to_le_bytes());
        v[56..72].copy_from_slice(&self.dirkey);
        let name = self.name.as_bytes();
        v[72] = name.len() as u8;
        v[73..73 + name.len()].copy_from_slice(name);
        for (i, s) in self.slots.iter().enumerate() {
            s.encode(&mut v[144 + i * Slot::LEN..]);
        }
        v
    }

    fn decode(id: u64, b: &[u8]) -> Result<(SubRec, BlockPtr)> {
        if b.len() != 144 + MAX_SLOTS * Slot::LEN || b[72] as usize > 63 {
            return Err(Error::Corrupt);
        }
        let name = core::str::from_utf8(&b[73..73 + b[72] as usize]).map_err(|_| Error::Corrupt)?;
        let mut slots = [Slot::EMPTY; MAX_SLOTS];
        for (i, s) in slots.iter_mut().enumerate() {
            *s = Slot::decode(&b[144 + i * Slot::LEN..]);
        }
        Ok((
            SubRec {
                id,
                flags: u32::from_le_bytes(b[36..40].try_into().unwrap()),
                parent: u64::from_le_bytes(b[40..48].try_into().unwrap()),
                created_gen: u64::from_le_bytes(b[48..56].try_into().unwrap()),
                dirkey: b[56..72].try_into().unwrap(),
                name: String::from(name),
                slots,
            },
            BlockPtr::decode(&b[..PTR_LEN]),
        ))
    }
}

struct Sub {
    rec: SubRec,
    root: Root,
    key: Option<Key>,
    dirty: bool,
}

impl Sub {
    fn encrypted(&self) -> bool {
        self.rec.flags & FLAG_ENCRYPTED != 0
    }
    fn readonly(&self) -> bool {
        self.rec.flags & FLAG_READONLY != 0
    }
}

// --- superblock -------------------------------------------------------------

const MAGIC: &[u8; 8] = b"POMELOFS";
const VERSION: u32 = 1;

#[derive(Clone, Debug)]
struct Superblock {
    uuid: [u8; 16],
    nblocks: u64,
    txg: u64,
    epoch: u32,
    alloc_active: u8,
    root_tree: BlockPtr,
    next_subvol: u64,
    label: [u8; 32],
    /// bit 0: unencrypted volumes use CRC32C tags (clear: SHA-256).
    flags: u8,
    /// Value of the rollback counter this state was written under.
    rollback: u64,
}

impl Superblock {
    fn encode(&self) -> [u8; BS] {
        let mut b = [0u8; BS];
        b[..8].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&VERSION.to_le_bytes());
        b[16..32].copy_from_slice(&self.uuid);
        b[32..40].copy_from_slice(&self.nblocks.to_le_bytes());
        b[40..48].copy_from_slice(&self.txg.to_le_bytes());
        b[48..52].copy_from_slice(&self.epoch.to_le_bytes());
        b[52] = self.alloc_active;
        b[53] = self.flags;
        self.root_tree.encode(&mut b[56..92]);
        b[96..104].copy_from_slice(&self.next_subvol.to_le_bytes());
        b[104..136].copy_from_slice(&self.label);
        b[136..144].copy_from_slice(&self.rollback.to_le_bytes());
        let crc = crc32c::checksum(&b[..BS - 4]);
        b[BS - 4..].copy_from_slice(&crc.to_le_bytes());
        b
    }

    fn decode(b: &[u8; BS]) -> Option<Superblock> {
        if &b[..8] != MAGIC || u32::from_le_bytes(b[8..12].try_into().unwrap()) != VERSION {
            return None;
        }
        if crc32c::checksum(&b[..BS - 4]) != u32::from_le_bytes(b[BS - 4..].try_into().unwrap()) {
            return None;
        }
        Some(Superblock {
            uuid: b[16..32].try_into().unwrap(),
            nblocks: u64::from_le_bytes(b[32..40].try_into().unwrap()),
            txg: u64::from_le_bytes(b[40..48].try_into().unwrap()),
            epoch: u32::from_le_bytes(b[48..52].try_into().unwrap()),
            alloc_active: b[52] & 1,
            flags: b[53],
            root_tree: BlockPtr::decode(&b[56..92]),
            next_subvol: u64::from_le_bytes(b[96..104].try_into().unwrap()),
            label: b[104..136].try_into().unwrap(),
            rollback: u64::from_le_bytes(b[136..144].try_into().unwrap()),
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SpaceInfo {
    pub block_size: u64,
    pub total: u64,
    pub free: u64,
}

mod fsck;
mod scrub;
pub use scrub::ScrubStatus;
#[cfg(test)]
mod tests;
pub use fsck::Report;

pub struct Fs<D: BlockIo> {
    pub st: Store<D>,
    root_tree: Root,
    rng: Box<dyn Rng>,
    sb: Superblock,
    subs: BTreeMap<u64, Sub>,
    readonly: bool,
    failed: bool,
    /// Something changed since the last commit.
    changed: bool,
    now: u64,
    guard: Option<Box<dyn RollbackGuard>>,
    /// Last value of the hardware counter seen.
    hw_counter: u64,
    /// When the counter was last advanced (`None`: at mount, time not known yet).
    last_bump: Option<u64>,
    scrub: Option<scrub::ScrubState>,
    /// The last failure was a file data block that did not match its tag: nothing else is damaged, so it does not stop writes.
    data_error: bool,
}

fn valid_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(Error::Invalid);
    }
    if name.len() > MAX_NAME {
        return Err(Error::NameTooLong);
    }
    Ok(())
}

impl<D: BlockIo> Fs<D> {
    // ------------------------------------------------------------------ mkfs

    pub fn mkfs(io: D, label: &str, rng: Box<dyn Rng>) -> Result<D> {
        Fs::mkfs_with(io, label, rng, false)
    }

    /// `strong`: unencrypted data and metadata are checked with SHA-256 (slower)
    /// instead of CRC32C.
    pub fn mkfs_with(mut io: D, label: &str, mut rng: Box<dyn Rng>, strong: bool) -> Result<D> {
        let nblocks = io.blocks();
        if nblocks < AllocMap::min_blocks() {
            return Err(Error::Invalid);
        }
        let mut alloc = AllocMap::format(nblocks);
        alloc.active = 1; // the first commit writes copy 0
        let mut uuid = [0u8; 16];
        rng.fill(&mut uuid);
        let mut lbl = [0u8; 32];
        let n = label.len().min(31);
        lbl[..n].copy_from_slice(&label.as_bytes()[..n]);
        let sb = Superblock {
            uuid,
            nblocks,
            txg: 0,
            epoch: 1,
            alloc_active: 1,
            root_tree: BlockPtr::NULL,
            next_subvol: DEFAULT_SUBVOL,
            label: lbl,
            flags: if strong { 0 } else { 1 },
            rollback: 0,
        };
        let mut fs = Fs {
            st: Store::new(io, alloc, 1),
            root_tree: Root::Empty,
            rng,
            sb,
            subs: BTreeMap::new(),
            readonly: false,
            failed: false,
            changed: true,
            now: 0,
            guard: None,
            hw_counter: 0,
            last_bump: None,
            scrub: None,
            data_error: false,
        };
        fs.st.plain = if strong { block::Plain::Sha } else { block::Plain::Fast };
        fs.create_subvolume_inner("default", None, 0)?;
        fs.commit()?;
        // A second commit so that both superblock slots hold valid states.
        fs.changed = true;
        fs.commit()?;
        Ok(fs.into_device())
    }

    pub fn into_device(self) -> D {
        self.st.io
    }

    // ----------------------------------------------------------------- mount

    pub fn mount(io: D, rng: Box<dyn Rng>, readonly: bool) -> Result<Fs<D>> {
        Fs::mount_guarded(io, rng, readonly, None, false)
    }

    /// Mount, checking the disk against a hardware rollback counter.  A volume
    /// never bound to a counter (recorded value 0) is refused unless `bind` is
    /// set: otherwise restoring a pre-binding copy would defeat the protection.
    pub fn mount_guarded(mut io: D, rng: Box<dyn Rng>, readonly: bool, mut guard: Option<Box<dyn RollbackGuard>>, bind: bool) -> Result<Fs<D>> {
        let mut best: Option<Superblock> = None;
        for slot in 0..2u64 {
            let mut b = [0u8; BS];
            if io.read(slot, &mut b).is_err() {
                continue;
            }
            if let Some(sb) = Superblock::decode(&b) {
                if best.as_ref().is_none_or(|x| sb.txg > x.txg) {
                    best = Some(sb);
                }
            }
        }
        let sb = best.ok_or(Error::Corrupt)?;
        if sb.nblocks > io.blocks() || sb.nblocks < AllocMap::min_blocks() {
            return Err(Error::Corrupt);
        }
        let alloc = AllocMap::load(&mut io, sb.nblocks, sb.alloc_active)?;
        let epoch = sb.epoch;
        let plain = if sb.flags & 1 != 0 { block::Plain::Fast } else { block::Plain::Sha };
        let mut hw_counter = 0;
        if let Some(g) = guard.as_mut() {
            hw_counter = g.read()?;
            if sb.rollback == 0 {
                if !bind || readonly {
                    return Err(Error::Rollback);
                }
            } else if sb.rollback < hw_counter {
                return Err(Error::Rollback);
            }
        }
        let mut fs = Fs {
            st: Store::new(io, alloc, epoch),
            root_tree: if sb.root_tree.is_null() { Root::Empty } else { Root::Disk(sb.root_tree) },
            rng,
            sb,
            subs: BTreeMap::new(),
            readonly,
            failed: false,
            changed: false,
            now: 0,
            guard,
            hw_counter,
            last_bump: None,
            scrub: None,
            data_error: false,
        };
        fs.st.plain = plain;
        if !readonly {
            // Nonces must never repeat: a new epoch before anything is written.
            fs.sb.epoch = fs.sb.epoch.checked_add(1).ok_or(Error::Corrupt)?;
            fs.st.set_epoch(fs.sb.epoch);
            if fs.guard.is_some() {
                fs.sb.rollback = fs.sb.rollback.max(fs.hw_counter) + 1;
            }
            fs.write_superblock(fs.sb.txg + 1, fs.sb.alloc_active)?;
            fs.sb.txg += 1;
            fs.advance_counter()?;
            fs.last_bump = None; // the clock is set after mounting
            fs.recover_orphans()?;
        }
        Ok(fs)
    }

    /// An I/O error or damaged metadata stopped the volume: every further change is refused until it is mounted again.
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    pub fn set_time(&mut self, now: u64) {
        self.now = now;
        if self.last_bump.is_none() {
            self.last_bump = Some(now);
        }
    }

    pub fn read_only(&self) -> bool {
        self.readonly || self.failed
    }

    pub fn label(&self) -> String {
        let end = self.sb.label.iter().position(|&b| b == 0).unwrap_or(32);
        String::from_utf8_lossy(&self.sb.label[..end]).into_owned()
    }

    pub fn uuid(&self) -> [u8; 16] {
        self.sb.uuid
    }

    pub fn generation(&self) -> u64 {
        self.sb.txg
    }

    pub fn space(&self) -> SpaceInfo {
        SpaceInfo {
            block_size: BS as u64,
            total: self.sb.nblocks - self.st.alloc.first_data,
            free: self.st.alloc.free_blocks(),
        }
    }

    fn write_superblock(&mut self, txg: u64, alloc_active: u8) -> Result<()> {
        let mut sb = self.sb.clone();
        sb.txg = txg;
        sb.alloc_active = alloc_active;
        sb.root_tree = match &self.root_tree {
            Root::Disk(p) => *p,
            Root::Empty => BlockPtr::NULL,
            Root::Mem(_) => return Err(Error::Invalid),
        };
        self.st.io.write(txg % 2, &sb.encode())?;
        self.st.io.flush()?;
        Ok(())
    }

    // ---------------------------------------------------------------- commit

    pub fn commit(&mut self) -> Result<()> {
        if self.readonly {
            return Ok(());
        }
        if self.failed {
            return Err(Error::Io);
        }
        if !self.changed {
            return Ok(());
        }
        let r = self.commit_inner();
        if r.is_err() {
            self.failed = true;
        }
        r
    }

    fn commit_inner(&mut self) -> Result<()> {
        self.st.flush_data()?;
        let ids: Vec<u64> = self.subs.iter().filter(|(_, s)| s.dirty).map(|(i, _)| *i).collect();
        for id in ids {
            let mut sub = self.subs.remove(&id).ok_or(Error::Corrupt)?;
            let r = self.st.flush(&mut sub.root, sub.key.as_ref());
            if r.is_ok() {
                if let Root::Disk(p) = sub.root {
                    let v = sub.rec.encode(&p);
                    let r2 = self.st.insert(&mut self.root_tree, K::new(id, T_SUBVOL, 0), v, None);
                    sub.dirty = r2.is_err();
                    self.subs.insert(id, sub);
                    r2?;
                    continue;
                }
            }
            self.subs.insert(id, sub);
            r?;
        }
        self.st.flush(&mut self.root_tree, None)?;
        let txg = self.sb.txg + 1;
        self.st.alloc.write_inactive(&mut self.st.io, txg)?;
        self.st.io.flush()?;
        let next_active = 1 - self.st.alloc.active;
        let bump = self.guard.is_some() && self.last_bump.is_some_and(|l| self.now.saturating_sub(l) >= BUMP_INTERVAL);
        if bump {
            // Record the higher value first: a crash before the TPM increment
            // leaves the disk ahead of the counter, which is harmless.
            self.sb.rollback = self.sb.rollback.max(self.hw_counter) + 1;
        }
        self.write_superblock(txg, next_active)?;
        self.sb.txg = txg;
        self.sb.alloc_active = next_active;
        if bump {
            self.advance_counter()?;
        }
        self.st.alloc.finish_commit();
        self.st.fresh.clear();
        self.changed = false;
        Ok(())
    }

    /// Bring the hardware counter up to the value the superblock records.
    fn advance_counter(&mut self) -> Result<()> {
        let target = self.sb.rollback;
        let Some(g) = self.guard.as_mut() else { return Ok(()) };
        let mut value = self.hw_counter;
        for _ in 0..16 {
            if value >= target {
                break;
            }
            value = g.increment()?;
        }
        if value < target {
            return Err(Error::Io);
        }
        self.hw_counter = value;
        self.last_bump = Some(self.now);
        if value > self.sb.rollback {
            self.sb.rollback = value; // written by the next commit
        }
        Ok(())
    }

    /// Final commit before the volume is detached: also advances the rollback counter.
    pub fn finish(&mut self) -> Result<()> {
        self.last_bump = Some(0);
        if self.guard.is_some() && !self.readonly {
            self.changed = true;
        }
        self.commit()
    }

    /// Start a modifying operation that needs about `blocks` new blocks.
    fn begin(&mut self, blocks: u64) -> Result<()> {
        if self.readonly {
            return Err(Error::ReadOnly);
        }
        if self.failed {
            return Err(Error::Io);
        }
        let need = blocks + RESERVE + self.st.dirty_nodes() as u64;
        let usable = |s: &Self| s.st.alloc.free_blocks().saturating_sub(s.st.alloc.held_count() as u64);
        if self.st.dirty_nodes() > 4096 || usable(self) < need {
            self.changed = true;
            self.commit()?;
            if usable(self) < blocks + RESERVE {
                return Err(Error::NoSpace);
            }
        }
        self.changed = true;
        Ok(())
    }

    fn fail<T>(&mut self, r: Result<T>) -> Result<T> {
        let soft = core::mem::take(&mut self.data_error);
        match r {
            // A file data block that fails its tag is that block's problem (EIO for the reader); the trees are fine.
            Err(Error::Auth) if soft => {}
            Err(Error::Io | Error::Corrupt | Error::Auth) => self.failed = true,
            _ => {}
        }
        r
    }

    // -------------------------------------------------------------- subvolume

    fn load_sub(&mut self, id: u64) -> Result<()> {
        if self.subs.contains_key(&id) {
            return Ok(());
        }
        let v = self.st.get(&self.root_tree, &K::new(id, T_SUBVOL, 0), None)?.ok_or(Error::NotFound)?;
        let (rec, ptr) = SubRec::decode(id, &v)?;
        self.subs.insert(id, Sub { rec, root: Root::Disk(ptr), key: None, dirty: false });
        Ok(())
    }

    fn with_sub<R>(&mut self, id: u64, write: bool, f: impl FnOnce(&mut Self, &mut Sub) -> Result<R>) -> Result<R> {
        self.load_sub(id)?;
        let mut sub = self.subs.remove(&id).ok_or(Error::NotFound)?;
        let r = if sub.encrypted() && sub.key.is_none() {
            Err(Error::Locked)
        } else if write && sub.readonly() {
            Err(Error::ReadOnly)
        } else {
            let r = f(self, &mut sub);
            if write {
                sub.dirty = true;
            }
            r
        };
        self.subs.insert(id, sub);
        self.fail(r)
    }

    fn create_subvolume_inner(&mut self, name: &str, pass: Option<&[u8]>, iters: u32) -> Result<u64> {
        if name.is_empty() || name.len() > 63 {
            return Err(Error::Invalid);
        }
        if self.list_subvolumes()?.iter().any(|s| s.name == name) {
            return Err(Error::Exists);
        }
        let id = self.sb.next_subvol;
        self.sb.next_subvol += 1;
        let mut dirkey = [0u8; 16];
        self.rng.fill(&mut dirkey);
        let mut rec = SubRec { id, flags: 0, parent: 0, created_gen: self.sb.txg + 1, dirkey, name: String::from(name), slots: [Slot::EMPTY; MAX_SLOTS] };
        let mut key = None;
        if let Some(pass) = pass {
            let mut master = [0u8; 32];
            self.rng.fill(&mut master);
            rec.flags |= FLAG_ENCRYPTED;
            rec.slots[0] = wrap_key(&master, pass, iters, &mut *self.rng);
            key = Some(master);
        }
        let mut root = Root::Empty;
        let now = self.now;
        let root_inode = Inode { mode: S_IFDIR | 0o755, nlink: 2, atime: now, mtime: now, ctime: now, ..Inode::default() };
        self.st.insert(&mut root, K::new(ROOT_INO, T_INODE, 0), root_inode.encode(), key.as_ref())?;
        self.st.insert(&mut root, K::new(0, T_META, 0), 2u64.to_le_bytes().to_vec(), key.as_ref())?;
        self.subs.insert(id, Sub { rec, root, key, dirty: true });
        Ok(id)
    }

    /// New empty subvolume.  With a passphrase it is encrypted under a fresh random key.
    pub fn create_subvolume(&mut self, name: &str, passphrase: Option<&[u8]>) -> Result<u64> {
        self.begin(8)?;
        let r = self.create_subvolume_inner(name, passphrase, 100_000);
        self.fail(r)
    }

    pub fn list_subvolumes(&mut self) -> Result<Vec<SubInfo>> {
        let items = self.st.range(&self.root_tree, &K::new(0, T_SUBVOL, 0), &K::new(u64::MAX, T_SUBVOL, u64::MAX), usize::MAX, None)?;
        let mut out = Vec::new();
        for (k, v) in items.into_iter().filter(|(k, _)| k.typ == T_SUBVOL) {
            let (rec, _) = SubRec::decode(k.obj, &v)?;
            out.push(SubInfo {
                id: rec.id,
                name: rec.name.clone(),
                parent: rec.parent,
                created_gen: rec.created_gen,
                readonly: rec.flags & FLAG_READONLY != 0,
                encrypted: rec.flags & FLAG_ENCRYPTED != 0,
                unlocked: rec.flags & FLAG_ENCRYPTED == 0 || self.subs.get(&k.obj).is_some_and(|s| s.key.is_some()),
            });
        }
        // A subvolume created since the last commit is only in memory.
        for (id, s) in &self.subs {
            if !out.iter().any(|o| o.id == *id) {
                out.push(SubInfo {
                    id: *id,
                    name: s.rec.name.clone(),
                    parent: s.rec.parent,
                    created_gen: s.rec.created_gen,
                    readonly: s.readonly(),
                    encrypted: s.encrypted(),
                    unlocked: !s.encrypted() || s.key.is_some(),
                });
            }
        }
        out.sort_by_key(|s| s.id);
        Ok(out)
    }

    pub fn find_subvolume(&mut self, name: &str) -> Result<u64> {
        self.list_subvolumes()?.into_iter().find(|s| s.name == name).map(|s| s.id).ok_or(Error::NotFound)
    }

    pub fn unlock(&mut self, id: u64, passphrase: &[u8]) -> Result<()> {
        self.load_sub(id)?;
        let sub = self.subs.get_mut(&id).ok_or(Error::NotFound)?;
        if !sub.encrypted() {
            return Ok(());
        }
        for slot in sub.rec.slots.iter().filter(|s| s.used()) {
            if let Some(k) = unwrap_key(slot, passphrase) {
                // The key must also open the tree (guards against a damaged slot table).
                if let Root::Disk(p) = &sub.root {
                    let p = *p;
                    self.st.forget_cached(p.block);
                    let probe = self.st.get(&Root::Disk(p), &K::new(ROOT_INO, T_INODE, 0), Some(&k));
                    if probe.is_err() {
                        return Err(Error::Auth);
                    }
                }
                self.subs.get_mut(&id).ok_or(Error::NotFound)?.key = Some(k);
                return Ok(());
            }
        }
        Err(Error::Auth)
    }

    fn adopt_key(&mut self, id: u64, k: Key) -> Result<()> {
        let sub = self.subs.get_mut(&id).ok_or(Error::NotFound)?;
        if let Root::Disk(p) = &sub.root {
            let p = *p;
            self.st.forget_cached(p.block);
            if self.st.get(&Root::Disk(p), &K::new(ROOT_INO, T_INODE, 0), Some(&k)).is_err() {
                return Err(Error::Auth);
            }
        }
        self.subs.get_mut(&id).ok_or(Error::NotFound)?.key = Some(k);
        Ok(())
    }

    /// Seal the (unlocked) subvolume's key with `store`, so that it can be unlocked later without a passphrase.
    pub fn seal_key(&mut self, id: u64, store: &mut dyn KeyStore) -> Result<()> {
        self.begin(4)?;
        self.load_sub(id)?;
        let key = self.subs.get(&id).and_then(|s| s.key).ok_or(Error::Locked)?;
        let blob = store.seal(&key)?;
        if blob.len() > crate::tree::MAX_VALUE {
            return Err(Error::TooBig);
        }
        self.st.insert(&mut self.root_tree, K::new(id, T_KEYBLOB, 0), blob, None)
    }

    pub fn has_sealed_key(&mut self, id: u64) -> Result<bool> {
        Ok(self.st.get(&self.root_tree, &K::new(id, T_KEYBLOB, 0), None)?.is_some())
    }

    /// Unlock with the sealed key (fails if the machine state the key was sealed to has changed).
    pub fn unlock_sealed(&mut self, id: u64, store: &mut dyn KeyStore) -> Result<()> {
        self.load_sub(id)?;
        if !self.subs.get(&id).ok_or(Error::NotFound)?.encrypted() {
            return Ok(());
        }
        let blob = self.st.get(&self.root_tree, &K::new(id, T_KEYBLOB, 0), None)?.ok_or(Error::NotFound)?;
        let key = store.unseal(&blob)?;
        self.adopt_key(id, key)
    }

    /// Forget the key (the data stays encrypted on disk).
    pub fn lock(&mut self, id: u64) -> Result<()> {
        self.commit()?;
        if let Some(sub) = self.subs.get_mut(&id) {
            if let Some(mut k) = sub.key.take() {
                wipe(&mut k);
            }
        }
        self.st.forget_clean_cache();
        Ok(())
    }

    /// Add another passphrase that unlocks the same data.
    pub fn add_passphrase(&mut self, id: u64, existing: &[u8], new: &[u8]) -> Result<()> {
        self.begin(4)?;
        self.unlock(id, existing)?;
        let sub = self.subs.get_mut(&id).ok_or(Error::NotFound)?;
        let master = sub.key.ok_or(Error::Locked)?;
        let free = sub.rec.slots.iter().position(|s| !s.used()).ok_or(Error::NoSpace)?;
        let slot = wrap_key(&master, new, 100_000, &mut *self.rng);
        let sub = self.subs.get_mut(&id).ok_or(Error::NotFound)?;
        sub.rec.slots[free] = slot;
        sub.dirty = true;
        Ok(())
    }

    /// Remove the passphrase `old` (at least one must remain).
    pub fn remove_passphrase(&mut self, id: u64, old: &[u8]) -> Result<()> {
        self.begin(4)?;
        self.load_sub(id)?;
        let sub = self.subs.get_mut(&id).ok_or(Error::NotFound)?;
        let used = sub.rec.slots.iter().filter(|s| s.used()).count();
        let idx = sub.rec.slots.iter().position(|s| s.used() && unwrap_key(s, old).is_some()).ok_or(Error::Auth)?;
        if used < 2 {
            return Err(Error::Invalid);
        }
        sub.rec.slots[idx] = Slot::EMPTY;
        sub.dirty = true;
        Ok(())
    }

    /// Snapshot of a subvolume: costs one new item, no data is copied.
    pub fn snapshot(&mut self, src: u64, name: &str, readonly: bool) -> Result<u64> {
        self.begin(8)?;
        if name.is_empty() || name.len() > 63 {
            return Err(Error::Invalid);
        }
        if self.list_subvolumes()?.iter().any(|s| s.name == name) {
            return Err(Error::Exists);
        }
        self.load_sub(src)?;
        // The snapshot is of the committed state, so commit first.
        self.changed = true;
        self.commit()?;
        let s = self.subs.get(&src).ok_or(Error::NotFound)?;
        let Root::Disk(root) = s.root.clone() else { return Err(Error::Corrupt) };
        let mut rec = s.rec.clone();
        let id = self.sb.next_subvol;
        self.sb.next_subvol += 1;
        rec.id = id;
        rec.name = String::from(name);
        rec.parent = src;
        rec.created_gen = self.sb.txg + 1;
        rec.flags = (rec.flags & !FLAG_READONLY) | if readonly { FLAG_READONLY } else { 0 };
        let r = (|| {
            self.st.alloc.inc(root.block)?;
            self.st.insert(&mut self.root_tree, K::new(id, T_SUBVOL, 0), rec.encode(&root), None)
        })();
        self.changed = true;
        self.fail(r)?;
        self.commit()?;
        // Same data, same key: a snapshot of an unlocked subvolume is unlocked.
        let key = self.subs.get(&src).and_then(|s| s.key);
        self.load_sub(id)?;
        if let Some(s) = self.subs.get_mut(&id) {
            s.key = key;
        }
        Ok(id)
    }

    /// Delete a subvolume or snapshot; blocks no other snapshot uses are freed.
    pub fn delete_subvolume(&mut self, id: u64) -> Result<()> {
        self.begin(8)?;
        if id == DEFAULT_SUBVOL {
            return Err(Error::Busy);
        }
        self.load_sub(id)?;
        self.changed = true;
        self.commit()?;
        let sub = self.subs.remove(&id).ok_or(Error::NotFound)?;
        if sub.encrypted() && sub.key.is_none() {
            self.subs.insert(id, sub);
            return Err(Error::Locked);
        }
        let r = (|| {
            self.st.remove(&mut self.root_tree, &K::new(id, T_SUBVOL, 0), None)?;
            self.st.free_tree(&sub.root, sub.key.as_ref())
        })();
        self.changed = true;
        self.fail(r)?;
        self.commit()
    }

    /// Go back to the state of snapshot `snap`.  The current state is kept as a
    /// new read-only snapshot, so a rollback can itself be undone.
    pub fn rollback(&mut self, id: u64, snap: u64) -> Result<u64> {
        self.begin(8)?;
        self.load_sub(id)?;
        self.load_sub(snap)?;
        let (name, same_key) = {
            let (a, b) = (self.subs.get(&id).ok_or(Error::NotFound)?, self.subs.get(&snap).ok_or(Error::NotFound)?);
            (alloc::format!("{}@before-rollback-{}", a.rec.name, self.sb.txg + 1), a.rec.slots[0].wrapped == b.rec.slots[0].wrapped && a.rec.flags & FLAG_ENCRYPTED == b.rec.flags & FLAG_ENCRYPTED)
        };
        if !same_key {
            return Err(Error::Invalid);
        }
        let backup = self.snapshot(id, &name[..name.len().min(63)], true)?;
        let Root::Disk(target) = self.subs.get(&snap).ok_or(Error::NotFound)?.root.clone() else { return Err(Error::Corrupt) };
        let r = (|| {
            self.st.alloc.inc(target.block)?;
            let sub = self.subs.get_mut(&id).ok_or(Error::NotFound)?;
            let Root::Disk(old) = sub.root.clone() else { return Err(Error::Corrupt) };
            sub.root = Root::Disk(target);
            sub.dirty = true;
            self.st.alloc.dec(old.block)?; // the backup snapshot still holds it
            Ok(())
        })();
        self.changed = true;
        self.fail(r)?;
        self.commit()?;
        Ok(backup)
    }

    // -------------------------------------------------------------- helpers

    fn iget(&mut self, s: &Sub, ino: u64) -> Result<Inode> {
        let v = self.st.get(&s.root, &K::new(ino, T_INODE, 0), s.key.as_ref())?.ok_or(Error::NotFound)?;
        Inode::decode(&v)
    }

    /// Store an inode and keep the change index up to date.
    fn iput(&mut self, s: &mut Sub, ino: u64, inode: &mut Inode) -> Result<()> {
        let txg = self.sb.txg + 1;
        if inode.changed_gen != txg {
            if inode.changed_gen != 0 {
                self.st.remove(&mut s.root, &K::new(inode.changed_gen, T_CHANGE, ino), s.key.as_ref())?;
            }
            self.st.insert(&mut s.root, K::new(txg, T_CHANGE, ino), Vec::new(), s.key.as_ref())?;
            inode.changed_gen = txg;
        }
        self.st.insert(&mut s.root, K::new(ino, T_INODE, 0), inode.encode(), s.key.as_ref())
    }

    fn next_ino(&mut self, s: &mut Sub) -> Result<u64> {
        let k = K::new(0, T_META, 0);
        let v = self.st.get(&s.root, &k, s.key.as_ref())?.ok_or(Error::Corrupt)?;
        let n = u64::from_le_bytes(v.try_into().map_err(|_| Error::Corrupt)?);
        self.st.insert(&mut s.root, k, (n + 1).to_le_bytes().to_vec(), s.key.as_ref())?;
        Ok(n)
    }

    fn dhash(s: &Sub, name: &str) -> u64 {
        let mut h = sha256::Sha256::new();
        h.update(&s.rec.dirkey);
        h.update(name.as_bytes());
        u64::from_le_bytes(h.finish()[..8].try_into().unwrap())
    }

    fn parse_group(v: &[u8]) -> Result<Vec<(u64, u8, String)>> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < v.len() {
            if at + 10 > v.len() {
                return Err(Error::Corrupt);
            }
            let ino = u64::from_le_bytes(v[at..at + 8].try_into().unwrap());
            let (kind, len) = (v[at + 8], v[at + 9] as usize);
            if at + 10 + len > v.len() {
                return Err(Error::Corrupt);
            }
            let name = core::str::from_utf8(&v[at + 10..at + 10 + len]).map_err(|_| Error::Corrupt)?;
            out.push((ino, kind, String::from(name)));
            at += 10 + len;
        }
        Ok(out)
    }

    fn group_bytes(g: &[(u64, u8, String)]) -> Vec<u8> {
        let mut v = Vec::new();
        for (ino, kind, name) in g {
            v.extend_from_slice(&ino.to_le_bytes());
            v.push(*kind);
            v.push(name.len() as u8);
            v.extend_from_slice(name.as_bytes());
        }
        v
    }

    fn dir_lookup(&mut self, s: &Sub, dir: u64, name: &str) -> Result<Option<(u64, u8)>> {
        let k = K::new(dir, T_DIRENT, Self::dhash(s, name));
        let Some(v) = self.st.get(&s.root, &k, s.key.as_ref())? else { return Ok(None) };
        Ok(Self::parse_group(&v)?.into_iter().find(|(_, _, n)| n == name).map(|(i, k, _)| (i, k)))
    }

    fn dir_add(&mut self, s: &mut Sub, dir: u64, name: &str, ino: u64, kind: u8) -> Result<()> {
        let k = K::new(dir, T_DIRENT, Self::dhash(s, name));
        let mut group = match self.st.get(&s.root, &k, s.key.as_ref())? {
            Some(v) => Self::parse_group(&v)?,
            None => Vec::new(),
        };
        if group.iter().any(|(_, _, n)| n == name) {
            return Err(Error::Exists);
        }
        group.push((ino, kind, String::from(name)));
        let bytes = Self::group_bytes(&group);
        self.st.insert(&mut s.root, k, bytes, s.key.as_ref())
    }

    fn dir_del(&mut self, s: &mut Sub, dir: u64, name: &str) -> Result<()> {
        let k = K::new(dir, T_DIRENT, Self::dhash(s, name));
        let v = self.st.get(&s.root, &k, s.key.as_ref())?.ok_or(Error::NotFound)?;
        let mut group = Self::parse_group(&v)?;
        let before = group.len();
        group.retain(|(_, _, n)| n != name);
        if group.len() == before {
            return Err(Error::NotFound);
        }
        if group.is_empty() {
            self.st.remove(&mut s.root, &k, s.key.as_ref())?;
        } else {
            let bytes = Self::group_bytes(&group);
            self.st.insert(&mut s.root, k, bytes, s.key.as_ref())?;
        }
        Ok(())
    }

    fn dir_is_empty(&mut self, s: &Sub, dir: u64) -> Result<bool> {
        let items = self.st.range(&s.root, &K::new(dir, T_DIRENT, 0), &K::new(dir, T_DIRENT, u64::MAX), 1, s.key.as_ref())?;
        Ok(items.is_empty())
    }

    // --------------------------------------------------------- namespace ops

    pub fn stat(&mut self, sub: u64, ino: u64) -> Result<Inode> {
        self.with_sub(sub, false, |fs, s| fs.iget(s, ino))
    }

    pub fn lookup(&mut self, sub: u64, dir: u64, name: &str) -> Result<Option<(u64, u8)>> {
        self.with_sub(sub, false, |fs, s| {
            if !fs.iget(s, dir)?.is_dir() {
                return Err(Error::NotDir);
            }
            fs.dir_lookup(s, dir, name)
        })
    }

    /// Entries of `dir` after `cookie` (0 = from the start), at most about `max`.
    pub fn readdir(&mut self, sub: u64, dir: u64, cookie: u64, max: usize) -> Result<Vec<DirEnt>> {
        self.with_sub(sub, false, |fs, s| {
            if !fs.iget(s, dir)?.is_dir() {
                return Err(Error::NotDir);
            }
            let lo = if cookie == 0 { 0 } else { cookie.checked_add(1).ok_or(Error::Invalid)? };
            let items = fs.st.range(&s.root, &K::new(dir, T_DIRENT, lo), &K::new(dir, T_DIRENT, u64::MAX), max.max(1), s.key.as_ref())?;
            let mut out = Vec::new();
            for (k, v) in items {
                for (ino, kind, name) in Self::parse_group(&v)? {
                    out.push(DirEnt { ino, kind, name, cookie: k.off });
                }
            }
            Ok(out)
        })
    }

    /// Create a file, directory or symlink inode named `name` in `dir`.
    pub fn create(&mut self, sub: u64, dir: u64, name: &str, mode: u32, uid: u32, gid: u32) -> Result<u64> {
        valid_name(name)?;
        self.begin(16)?;
        let now = self.now;
        self.with_sub(sub, true, |fs, s| {
            let mut d = fs.iget(s, dir)?;
            if !d.is_dir() {
                return Err(Error::NotDir);
            }
            if d.attr_flags() & FL_IMMUTABLE != 0 {
                return Err(Error::Immutable);
            }
            if fs.dir_lookup(s, dir, name)?.is_some() {
                return Err(Error::Exists);
            }
            let ino = fs.next_ino(s)?;
            let is_dir = mode & S_IFMT == S_IFDIR;
            let mut inode = Inode { mode, uid, gid, nlink: if is_dir { 2 } else { 1 }, atime: now, mtime: now, ctime: now, ..Inode::default() };
            fs.dir_add(s, dir, name, ino, (mode >> 12) as u8)?;
            fs.iput(s, ino, &mut inode)?;
            d.mtime = now;
            d.ctime = now;
            d.size += 1;
            if is_dir {
                d.nlink += 1;
            }
            fs.iput(s, dir, &mut d)?;
            Ok(ino)
        })
    }

    pub fn link(&mut self, sub: u64, dir: u64, name: &str, ino: u64) -> Result<()> {
        valid_name(name)?;
        self.begin(8)?;
        let now = self.now;
        self.with_sub(sub, true, |fs, s| {
            let mut d = fs.iget(s, dir)?;
            if !d.is_dir() {
                return Err(Error::NotDir);
            }
            let mut inode = fs.iget(s, ino)?;
            if inode.is_dir() {
                return Err(Error::IsDir);
            }
            if inode.nlink == 0 {
                return Err(Error::NotFound);
            }
            if inode.attr_flags() != 0 || d.attr_flags() & FL_IMMUTABLE != 0 {
                return Err(Error::Immutable);
            }
            fs.dir_add(s, dir, name, ino, (inode.mode >> 12) as u8)?;
            inode.nlink += 1;
            inode.ctime = now;
            fs.iput(s, ino, &mut inode)?;
            d.mtime = now;
            d.ctime = now;
            d.size += 1;
            fs.iput(s, dir, &mut d)
        })
    }

    /// Remove the name `name`; the inode is freed by `release` once nothing uses it.
    pub fn remove(&mut self, sub: u64, dir: u64, name: &str, want_dir: bool) -> Result<u64> {
        self.begin(8)?;
        let now = self.now;
        self.with_sub(sub, true, |fs, s| {
            let mut d = fs.iget(s, dir)?;
            let (ino, _) = fs.dir_lookup(s, dir, name)?.ok_or(Error::NotFound)?;
            let mut inode = fs.iget(s, ino)?;
            if inode.is_dir() != want_dir {
                return Err(if want_dir { Error::NotDir } else { Error::IsDir });
            }
            if inode.attr_flags() != 0 || d.attr_flags() != 0 {
                return Err(Error::Immutable);
            }
            if want_dir && !fs.dir_is_empty(s, ino)? {
                return Err(Error::NotEmpty);
            }
            fs.dir_del(s, dir, name)?;
            if inode.is_dir() {
                inode.nlink = 0;
                d.nlink = d.nlink.saturating_sub(1);
            } else {
                inode.nlink = inode.nlink.saturating_sub(1);
            }
            inode.ctime = now;
            if inode.nlink == 0 {
                fs.st.insert(&mut s.root, K::new(ino, T_ORPHAN, 0), Vec::new(), s.key.as_ref())?;
            }
            fs.iput(s, ino, &mut inode)?;
            d.mtime = now;
            d.ctime = now;
            d.size = d.size.saturating_sub(1);
            fs.iput(s, dir, &mut d)?;
            Ok(ino)
        })
    }

    /// `rename(2)`: returns the inode that was replaced, if any.
    pub fn rename(&mut self, sub: u64, odir: u64, oname: &str, ndir: u64, nname: &str) -> Result<Option<u64>> {
        valid_name(nname)?;
        self.begin(16)?;
        let now = self.now;
        self.with_sub(sub, true, |fs, s| {
            let (ino, kind) = fs.dir_lookup(s, odir, oname)?.ok_or(Error::NotFound)?;
            if odir == ndir && oname == nname {
                return Ok(None);
            }
            let mut nd = fs.iget(s, ndir)?;
            if !nd.is_dir() {
                return Err(Error::NotDir);
            }
            let mut inode = fs.iget(s, ino)?;
            if inode.attr_flags() != 0 || fs.iget(s, odir)?.attr_flags() != 0 || nd.attr_flags() & FL_IMMUTABLE != 0 {
                return Err(Error::Immutable);
            }
            let mut replaced = None;
            if let Some((rino, _)) = fs.dir_lookup(s, ndir, nname)? {
                let mut r = fs.iget(s, rino)?;
                if r.attr_flags() != 0 || nd.attr_flags() != 0 {
                    return Err(Error::Immutable);
                }
                if r.is_dir() != inode.is_dir() {
                    return Err(if inode.is_dir() { Error::NotDir } else { Error::IsDir });
                }
                if r.is_dir() && !fs.dir_is_empty(s, rino)? {
                    return Err(Error::NotEmpty);
                }
                fs.dir_del(s, ndir, nname)?;
                if r.is_dir() {
                    r.nlink = 0;
                    nd.nlink = nd.nlink.saturating_sub(1);
                } else {
                    r.nlink = r.nlink.saturating_sub(1);
                }
                nd.size = nd.size.saturating_sub(1);
                r.ctime = now;
                if r.nlink == 0 {
                    fs.st.insert(&mut s.root, K::new(rino, T_ORPHAN, 0), Vec::new(), s.key.as_ref())?;
                }
                fs.iput(s, rino, &mut r)?;
                replaced = Some(rino);
            }
            if odir == ndir {
                // One directory object: keep a single copy of it.
                fs.dir_del(s, odir, oname)?;
                fs.dir_add(s, ndir, nname, ino, kind)?;
                nd.mtime = now;
                nd.ctime = now;
                fs.iput(s, ndir, &mut nd)?;
            } else {
                let mut od = fs.iget(s, odir)?;
                fs.dir_del(s, odir, oname)?;
                fs.dir_add(s, ndir, nname, ino, kind)?;
                od.size = od.size.saturating_sub(1);
                nd.size += 1;
                if inode.is_dir() {
                    od.nlink = od.nlink.saturating_sub(1);
                    nd.nlink += 1;
                }
                od.mtime = now;
                od.ctime = now;
                nd.mtime = now;
                nd.ctime = now;
                fs.iput(s, odir, &mut od)?;
                fs.iput(s, ndir, &mut nd)?;
            }
            inode.ctime = now;
            fs.iput(s, ino, &mut inode)?;
            Ok(replaced)
        })
    }

    pub fn set_attr(&mut self, sub: u64, ino: u64, mode: Option<u32>, uid: Option<u32>, gid: Option<u32>, mtime: Option<u64>) -> Result<()> {
        self.begin(4)?;
        let now = self.now;
        self.with_sub(sub, true, |fs, s| {
            let mut i = fs.iget(s, ino)?;
            let before = i;
            if i.attr_flags() & FL_IMMUTABLE != 0 {
                return Err(Error::Immutable);
            }
            if let Some(m) = mode {
                i.mode = (i.mode & S_IFMT) | (m & 0o7777);
            }
            if let Some(u) = uid {
                i.uid = u;
            }
            if let Some(g) = gid {
                i.gid = g;
            }
            if let Some(t) = mtime {
                i.mtime = t;
            }
            if i == before {
                return Ok(()); // e.g. the write-back that just set this very time
            }
            i.ctime = now;
            fs.iput(s, ino, &mut i)
        })
    }

    /// Attribute flags of an inode (`FL_IMMUTABLE`, `FL_APPEND`).
    pub fn get_flags(&mut self, sub: u64, ino: u64) -> Result<u32> {
        self.with_sub(sub, false, |fs, s| Ok(fs.iget(s, ino)?.attr_flags()))
    }

    /// Set the attribute flags of an inode (only the two known bits change; others in `flags` are an error).
    pub fn set_flags(&mut self, sub: u64, ino: u64, flags: u32) -> Result<()> {
        if flags & !(FL_IMMUTABLE | FL_APPEND) != 0 {
            return Err(Error::Invalid);
        }
        self.begin(4)?;
        let now = self.now;
        self.with_sub(sub, true, |fs, s| {
            let mut i = fs.iget(s, ino)?;
            if i.mode & S_IFMT == 0o060000 || i.mode & S_IFMT == 0o020000 {
                return Err(Error::Invalid); // device nodes use rdev for the device number
            }
            let mask = ((FL_IMMUTABLE | FL_APPEND) as u64) << 32;
            let new = (i.rdev & !mask) | ((flags as u64) << 32);
            if new == i.rdev {
                return Ok(());
            }
            i.rdev = new;
            i.ctime = now;
            fs.iput(s, ino, &mut i)
        })
    }

    // -------------------------------------------------------------- file data

    // --- tags: one per disk block, in the subvolume's own tree --------------

    /// Forget the tags of disk blocks `[start, start + n)`.
    fn tags_cut(&mut self, s: &mut Sub, start: u64, n: u64) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        let key = s.key;
        let plain = key.is_none();
        // A run begins at most MAX_TAG_RUN - 1 blocks before a block it covers.
        let lo = start.saturating_sub(MAX_TAG_RUN as u64 - 1);
        let items = self.st.range(&s.root, &K::new(TAG_OBJ, T_TAG, lo), &K::new(TAG_OBJ, T_TAG, start + n - 1), usize::MAX, key.as_ref())?;
        for (k, v) in items {
            let run = Run::decode(k.off, &v)?;
            let end = k.off + run.len() as u64;
            if end <= start {
                continue;
            }
            self.st.remove(&mut s.root, &k, key.as_ref())?;
            if k.off < start {
                let left = run.slice(0, (start - k.off) as usize);
                self.st.insert(&mut s.root, K::new(TAG_OBJ, T_TAG, left.block), left.encode(plain), key.as_ref())?;
            }
            if end > start + n {
                let right = run.slice((start + n - k.off) as usize, run.len());
                self.st.insert(&mut s.root, K::new(TAG_OBJ, T_TAG, right.block), right.encode(plain), key.as_ref())?;
            }
        }
        Ok(())
    }

    /// Record the tags (and nonces) of freshly written blocks.  Tags of
    /// neighbouring disk blocks share an item: many small files written one
    /// after the other need one item per 60 blocks, not one each.
    fn tags_put(&mut self, s: &mut Sub, run: &Run) -> Result<()> {
        let key = s.key;
        let plain = key.is_none();
        let (start, n) = (run.block, run.len() as u64);
        let lo = start.saturating_sub(MAX_TAG_RUN as u64 - 1);
        let items = self.st.range(&s.root, &K::new(TAG_OBJ, T_TAG, lo), &K::new(TAG_OBJ, T_TAG, start + n - 1), usize::MAX, key.as_ref())?;
        // What ends up stored: an item that stops right before the new blocks
        // is continued; anything an earlier owner left on these blocks goes.
        let mut head: Option<Run> = None;
        for (k, v) in items {
            let old = Run::decode(k.off, &v)?;
            let end = k.off + old.len() as u64;
            if end < start || (end == start && old.len() >= MAX_TAG_RUN) {
                continue;
            }
            if k.off < start {
                // Its key is reused by the item written below: no separate removal.
                head = Some(old.slice(0, (start - k.off) as usize));
            } else {
                self.st.remove(&mut s.root, &k, key.as_ref())?;
            }
            if end > start + n {
                let right = old.slice((start + n - k.off) as usize, old.len());
                self.st.insert(&mut s.root, K::new(TAG_OBJ, T_TAG, right.block), right.encode(plain), key.as_ref())?;
            }
        }
        let whole = match head {
            Some(mut h) => {
                h.nonces.extend_from_slice(&run.nonces);
                h.tags.extend_from_slice(&run.tags);
                h
            }
            None => run.clone(),
        };
        for piece in whole.pieces(plain) {
            self.st.insert(&mut s.root, K::new(TAG_OBJ, T_TAG, piece.block), piece.encode(plain), key.as_ref())?;
        }
        Ok(())
    }

    /// Pointers (with tags) of disk blocks `[start, start + n)`; every one must have a tag.
    fn tags_get(&mut self, s: &Sub, start: u64, n: u64) -> Result<Vec<BlockPtr>> {
        let lo = start.saturating_sub(MAX_TAG_RUN as u64 - 1);
        let items = self.st.range(&s.root, &K::new(TAG_OBJ, T_TAG, lo), &K::new(TAG_OBJ, T_TAG, start + n - 1), usize::MAX, s.key.as_ref())?;
        let mut out: Vec<Option<BlockPtr>> = alloc::vec![None; n as usize];
        for (k, v) in items {
            let run = Run::decode(k.off, &v)?;
            for i in 0..run.len() {
                let b = k.off + i as u64;
                if b >= start && b < start + n {
                    out[(b - start) as usize] = Some(run.ptr(i));
                }
            }
        }
        out.into_iter().collect::<Option<Vec<BlockPtr>>>().ok_or(Error::Corrupt)
    }

    // --- extents: file blocks -> disk blocks ---------------------------------

    /// Extents (with the file block each starts at) that overlap file blocks `[a, b)`, in order.
    fn extents_in(&mut self, s: &Sub, ino: u64, a: u64, b: u64) -> Result<Vec<(u64, Ext)>> {
        let mut out = Vec::new();
        if b <= a {
            return Ok(out);
        }
        let key = s.key;
        // The extent that starts at or before `a` may reach into the range.
        if let Some((k, v)) = self.st.floor(&s.root, &K::new(ino, T_DATA, a), key.as_ref())? {
            if k.obj == ino && k.typ == T_DATA {
                let e = Ext::decode(&v)?;
                if k.off + e.n > a {
                    out.push((k.off, e));
                }
            }
        }
        if b - a > 1 {
            let hi = if b == u64::MAX { u64::MAX } else { b - 1 };
            for (k, v) in self.st.range(&s.root, &K::new(ino, T_DATA, a + 1), &K::new(ino, T_DATA, hi), usize::MAX, key.as_ref())? {
                out.push((k.off, Ext::decode(&v)?));
            }
        }
        Ok(out)
    }

    /// The pointer of one file block, if it has storage.
    fn block_ptr(&mut self, s: &Sub, ino: u64, blk: u64) -> Result<Option<BlockPtr>> {
        for (first, e) in self.extents_in(s, ino, blk, blk + 1)? {
            if blk >= first && blk < first + e.n {
                return Ok(self.tags_get(s, e.disk + (blk - first), 1)?.pop());
            }
        }
        Ok(None)
    }

    /// Give up this file's reference to disk blocks `[disk, disk + n)`; the tags
    /// of blocks nothing references any more are removed.
    fn drop_range(&mut self, s: &mut Sub, disk: u64, n: u64) -> Result<()> {
        let mut freed_from: Option<u64> = None;
        for b in disk..disk + n {
            let freed = self.st.drop_block(b)?;
            match (freed, freed_from) {
                (true, None) => freed_from = Some(b),
                (false, Some(from)) => {
                    self.tags_cut(s, from, b - from)?;
                    freed_from = None;
                }
                _ => {}
            }
        }
        if let Some(from) = freed_from {
            self.tags_cut(s, from, disk + n - from)?;
        }
        Ok(())
    }

    /// Replace the storage of file blocks `[a, b)` by `new` (extents inside the
    /// range, or nothing to just drop them).  Parts of old extents outside
    /// `[a, b)` stay.
    fn replace_blocks(&mut self, s: &mut Sub, ino: u64, a: u64, b: u64, new: Vec<(u64, Ext)>) -> Result<()> {
        let old = self.extents_in(s, ino, a, b)?;
        let key = s.key;
        let mut keep: Vec<(u64, Ext)> = Vec::new();
        let mut dropped: Vec<(u64, u64)> = Vec::new();
        for (first, e) in &old {
            let end = first + e.n;
            self.st.remove(&mut s.root, &K::new(ino, T_DATA, *first), key.as_ref())?;
            if *first < a {
                keep.push((*first, Ext { disk: e.disk, n: a - first }));
            }
            if end > b {
                keep.push((b, Ext { disk: e.disk + (b - first), n: end - b }));
            }
            let (x, y) = ((*first).max(a), end.min(b));
            dropped.push((e.disk + (x - first), y - x));
        }
        for (first, e) in keep.into_iter().chain(new) {
            self.st.insert(&mut s.root, K::new(ino, T_DATA, first), e.encode(), key.as_ref())?;
        }
        // Only now give the old blocks up: changing the tree may have copied a
        // shared leaf, which adds a reference to each block it points to.
        for (disk, n) in dropped {
            self.drop_range(s, disk, n)?;
        }
        Ok(())
    }

    /// Record freshly written runs as the storage of file blocks from `at` on;
    /// returns the extents (not yet inserted).
    fn place(&mut self, s: &mut Sub, mut at: u64, runs: Vec<Run>) -> Result<Vec<(u64, Ext)>> {
        let mut out = Vec::with_capacity(runs.len());
        for run in runs {
            self.tags_put(s, &run)?;
            out.push((at, Ext { disk: run.block, n: run.len() as u64 }));
            at += run.len() as u64;
        }
        Ok(out)
    }

    /// Store complete blocks `bufs` as file blocks `first, first+1, ...`.
    fn put_blocks(&mut self, s: &mut Sub, ino: u64, first: u64, bufs: &[[u8; BS]]) -> Result<()> {
        let key = s.key;
        // Blocks this transaction already owns exclusively are rewritten in place.
        let mut in_place: Vec<BlockPtr> = Vec::new();
        let mut fresh_needed: Vec<usize> = Vec::new();
        let old = self.extents_in(s, ino, first, first + bufs.len() as u64)?;
        for (i, buf) in bufs.iter().enumerate() {
            let blk = first + i as u64;
            let disk = old.iter().find(|(f, e)| blk >= *f && blk < f + e.n).map(|(f, e)| e.disk + (blk - f));
            let reused = match disk {
                Some(d) => self.st.rewrite_data(key.as_ref(), &BlockPtr { block: d, nonce: [0; 12], tag: [0; 16] }, buf)?,
                None => None,
            };
            match reused {
                Some(np) => in_place.push(np),
                None => fresh_needed.push(i),
            }
        }
        // New tags for the blocks rewritten in place (the extents stay as they are).
        let mut k = 0;
        while k < in_place.len() {
            let mut e = k + 1;
            while e < in_place.len() && in_place[e].block == in_place[e - 1].block + 1 {
                e += 1;
            }
            self.tags_put(s, &Run::from_ptrs(&in_place[k..e]))?;
            k = e;
        }
        // Consecutive blocks that need new storage are written together.
        let mut k = 0;
        while k < fresh_needed.len() {
            let mut e = k + 1;
            while e < fresh_needed.len() && fresh_needed[e] == fresh_needed[e - 1] + 1 && e - k < 256 {
                e += 1;
            }
            let (i0, i1) = (fresh_needed[k], fresh_needed[e - 1] + 1);
            let slices: Vec<&[u8]> = bufs[i0..i1].iter().map(|b| &b[..]).collect();
            let runs = self.st.write_data_pages(key.as_ref(), &slices, BS)?;
            let placed = self.place(s, first + i0 as u64, runs)?;
            self.replace_blocks(s, ino, first + i0 as u64, first + i1 as u64, placed)?;
            k = e;
        }
        Ok(())
    }

    pub fn read(&mut self, sub: u64, ino: u64, off: u64, buf: &mut [u8]) -> Result<usize> {
        self.with_sub(sub, false, |fs, s| {
            let inode = fs.iget(s, ino)?;
            if inode.is_dir() {
                return Err(Error::IsDir);
            }
            if off >= inode.size || buf.is_empty() {
                return Ok(0);
            }
            let len = (buf.len() as u64).min(inode.size - off) as usize;
            let (b0, b1) = (off / BS as u64, (off + len as u64 - 1) / BS as u64);
            let nblocks = (b1 - b0 + 1) as usize;
            // Whole blocks (the usual case for page-cache fills) are read straight into the caller's buffer.
            let direct = off % BS as u64 == 0 && len == nblocks * BS;
            let mut tmp: Vec<u8> = if direct { Vec::new() } else { alloc::vec![0u8; nblocks * BS] };
            let out: &mut [u8] = if direct { &mut buf[..len] } else { &mut tmp[..] };
            // The pieces of one read: every extent's part of the range, in order; all go to the device together.
            let mut pieces: Vec<(Vec<BlockPtr>, usize)> = Vec::new();
            for (first, e) in fs.extents_in(s, ino, b0, b1 + 1)? {
                let (from, to) = (first.max(b0), (first + e.n).min(b1 + 1));
                if from >= to {
                    continue;
                }
                pieces.push((fs.tags_get(s, e.disk + (from - first), to - from)?, (from - b0) as usize * BS));
            }
            // Holes read as zeros: only needed when the extents do not cover the whole range.
            if pieces.iter().map(|p| p.0.len()).sum::<usize>() != nblocks {
                out.fill(0);
            }
            let mut rest: &mut [u8] = out;
            let mut consumed = 0;
            let mut jobs: Vec<(&[BlockPtr], &mut [u8])> = Vec::with_capacity(pieces.len());
            for (ptrs, at) in &pieces {
                let (_, tail) = core::mem::take(&mut rest).split_at_mut(*at - consumed);
                let (head, tail) = tail.split_at_mut(ptrs.len() * BS);
                jobs.push((&ptrs[..], head));
                rest = tail;
                consumed = *at + ptrs.len() * BS;
            }
            if let Err(e) = fs.st.read_data_many(s.key.as_ref(), &mut jobs) {
                fs.data_error = e == Error::Auth;
                return Err(e);
            }
            drop(jobs);
            if !direct {
                let start = (off - b0 * BS as u64) as usize;
                buf[..len].copy_from_slice(&tmp[start..start + len]);
            }
            Ok(len)
        })
    }

    pub fn write(&mut self, sub: u64, ino: u64, off: u64, data: &[u8]) -> Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let end = off.checked_add(data.len() as u64).filter(|&e| e <= MAX_FILE).ok_or(Error::TooBig)?;
        let blocks = (end - 1) / BS as u64 - off / BS as u64 + 1;
        self.begin(blocks + blocks / 8 + 8)?;
        let now = self.now;
        self.with_sub(sub, true, |fs, s| {
            let mut inode = fs.iget(s, ino)?;
            if inode.is_dir() {
                return Err(Error::IsDir);
            }
            if inode.attr_flags() & FL_IMMUTABLE != 0 || (inode.attr_flags() & FL_APPEND != 0 && off < inode.size) {
                return Err(Error::Immutable);
            }
            let (b0, b1) = (off / BS as u64, (end - 1) / BS as u64);
            let mut g = b0;
            while g <= b1 {
                let g_end = (g + MAX_RUN as u64 - 1).min(b1);
                let mut bufs: Vec<[u8; BS]> = Vec::with_capacity((g_end - g + 1) as usize);
                for blk in g..=g_end {
                    let lo = off.max(blk * BS as u64) - blk * BS as u64;
                    let hi = end.min((blk + 1) * BS as u64) - blk * BS as u64;
                    let mut buf = [0u8; BS];
                    // Existing contents are only needed for partly written blocks (the first and last).
                    if hi - lo < BS as u64 {
                        if let Some(p) = fs.block_ptr(s, ino, blk)? {
                            fs.st.read_data(s.key.as_ref(), core::slice::from_ref(&p), &mut buf)?;
                        }
                    }
                    let src = &data[(blk * BS as u64 + lo - off) as usize..(blk * BS as u64 + hi - off) as usize];
                    buf[lo as usize..hi as usize].copy_from_slice(src);
                    bufs.push(buf);
                }
                fs.put_blocks(s, ino, g, &bufs)?;
                g = g_end + 1;
            }
            if end > inode.size {
                inode.size = end;
            }
            inode.mtime = now;
            inode.ctime = now;
            fs.iput(s, ino, &mut inode)?;
            Ok(data.len())
        })
    }

    pub fn truncate(&mut self, sub: u64, ino: u64, size: u64) -> Result<()> {
        if size > MAX_FILE {
            return Err(Error::TooBig);
        }
        self.begin(8)?;
        let now = self.now;
        self.with_sub(sub, true, |fs, s| {
            let mut inode = fs.iget(s, ino)?;
            if inode.is_dir() {
                return Err(Error::IsDir);
            }
            if inode.attr_flags() != 0 {
                return Err(Error::Immutable);
            }
            fs.shrink(s, ino, &inode, size)?;
            inode.size = size;
            inode.mtime = now;
            inode.ctime = now;
            fs.iput(s, ino, &mut inode)
        })
    }

    /// Drop the data past `size` (if the file is longer) and zero the rest of the last block.
    fn shrink(&mut self, s: &mut Sub, ino: u64, inode: &Inode, size: u64) -> Result<()> {
        if size >= inode.size {
            return Ok(());
        }
        self.drop_blocks_from(s, ino, size.div_ceil(BS as u64))?;
        let tail = (size % BS as u64) as usize;
        if tail != 0 {
            let blk = size / BS as u64;
            if let Some(p) = self.block_ptr(s, ino, blk)? {
                let mut buf = [0u8; BS];
                self.st.read_data(s.key.as_ref(), core::slice::from_ref(&p), &mut buf)?;
                buf[tail..].fill(0);
                self.put_blocks(s, ino, blk, core::slice::from_ref(&buf))?;
            }
        }
        Ok(())
    }

    /// Store whole pages of a file and set its size, in one step: what a page
    /// cache hands over at write-back.  `pages` are (file block, 4096 bytes) in
    /// ascending order; pages at or beyond `size` are ignored and the last
    /// block is cut at `size`.  Data that extends the file is copied once,
    /// needs no lookup of what was there before, and continues the file's last
    /// extent when it lands right behind it on disk.
    pub fn write_pages(&mut self, sub: u64, ino: u64, size: u64, pages: &[(u64, &[u8])]) -> Result<()> {
        if size > MAX_FILE {
            return Err(Error::TooBig);
        }
        if pages.windows(2).any(|w| w[1].0 <= w[0].0) || pages.iter().any(|p| p.1.len() != BS) {
            return Err(Error::Invalid);
        }
        let n = pages.len() as u64;
        self.begin(n + n / 8 + 16)?;
        let now = self.now;
        self.with_sub(sub, true, |fs, s| {
            let mut inode = fs.iget(s, ino)?;
            if inode.is_dir() {
                return Err(Error::IsDir);
            }
            // Write-back of an append-only file stores its new tail (and the unchanged old last page); a file that
            // is immutable has nothing to write back.  Shrinking an append-only file is never allowed.
            if inode.attr_flags() & FL_IMMUTABLE != 0 || (inode.attr_flags() & FL_APPEND != 0 && size < inode.size) {
                return Err(Error::Immutable);
            }
            fs.shrink(s, ino, &inode, size)?;
            if size < inode.size {
                inode.size = size;
            }
            // Blocks from here on have never had storage.
            let old_blocks = inode.size.div_ceil(BS as u64);
            let key = s.key;
            // The extent the next piece of new data may continue (looked up once).
            let mut tail: Option<(u64, Ext)> = None;
            let mut tail_known = false;
            let mut i = 0;
            while i < pages.len() && pages[i].0 * (BS as u64) < size {
                let first = pages[i].0;
                // New data goes out in pieces of up to 1 MiB; replacing existing blocks works in smaller groups.
                let cap = if first >= old_blocks { 256 } else { MAX_RUN };
                let mut j = i + 1;
                while j < pages.len() && pages[j].0 == pages[j - 1].0 + 1 && j - i < cap && pages[j].0 * (BS as u64) < size {
                    j += 1;
                }
                let last_len = (size - pages[j - 1].0 * BS as u64).min(BS as u64) as usize;
                if first >= old_blocks {
                    let slices: Vec<&[u8]> = pages[i..j].iter().map(|p| p.1).collect();
                    let mut at = first;
                    for run in fs.st.write_data_pages(key.as_ref(), &slices, last_len)? {
                        let len = run.len() as u64;
                        fs.tags_put(s, &run)?;
                        if !tail_known {
                            tail_known = true;
                            tail = if at > 0 { fs.extents_in(s, ino, at - 1, at)?.pop() } else { None };
                        }
                        let ext = match tail {
                            Some((f, e)) if f + e.n == at && e.disk + e.n == run.block && e.n + len <= MAX_EXT => (f, Ext { disk: e.disk, n: e.n + len }),
                            _ => (at, Ext { disk: run.block, n: len }),
                        };
                        fs.st.insert(&mut s.root, K::new(ino, T_DATA, ext.0), ext.1.encode(), key.as_ref())?;
                        tail = Some(ext);
                        at += len;
                    }
                } else {
                    let mut bufs: Vec<[u8; BS]> = Vec::with_capacity(j - i);
                    for (k, p) in pages[i..j].iter().enumerate() {
                        let mut b = [0u8; BS];
                        let len = if i + k + 1 == j { last_len } else { BS };
                        b[..len].copy_from_slice(&p.1[..len]);
                        bufs.push(b);
                    }
                    fs.put_blocks(s, ino, first, &bufs)?;
                    tail_known = false;
                }
                i = j;
            }
            inode.size = size;
            inode.mtime = now;
            inode.ctime = now;
            fs.iput(s, ino, &mut inode)
        })
    }

    /// Drop every data block of `ino` from file block `first` on.
    fn drop_blocks_from(&mut self, s: &mut Sub, ino: u64, first: u64) -> Result<()> {
        self.replace_blocks(s, ino, first, u64::MAX, Vec::new())
    }

    /// The last use of `ino` is over.  If it has no names left, free it.
    pub fn release(&mut self, sub: u64, ino: u64) -> Result<()> {
        self.begin(4)?;
        let txg = self.sb.txg + 1;
        self.with_sub(sub, true, |fs, s| {
            let inode = match fs.iget(s, ino) {
                Ok(i) => i,
                Err(Error::NotFound) => return Ok(()),
                Err(e) => return Err(e),
            };
            if inode.nlink != 0 {
                return Ok(());
            }
            fs.drop_blocks_from(s, ino, 0)?;
            fs.st.remove(&mut s.root, &K::new(ino, T_INODE, 0), s.key.as_ref())?;
            fs.st.remove(&mut s.root, &K::new(ino, T_ORPHAN, 0), s.key.as_ref())?;
            if inode.changed_gen != 0 {
                fs.st.remove(&mut s.root, &K::new(inode.changed_gen, T_CHANGE, ino), s.key.as_ref())?;
            }
            // A deletion is a change too (value 1 marks it).
            fs.st.insert(&mut s.root, K::new(txg, T_CHANGE, ino), alloc::vec![1], s.key.as_ref())
        })
    }

    /// Free inodes that were unlinked but still open when the system stopped.
    /// Only subvolumes that are readable without a key are processed.
    fn recover_orphans(&mut self) -> Result<()> {
        let subs: Vec<u64> = self.list_subvolumes()?.into_iter().filter(|s| !s.encrypted && !s.readonly).map(|s| s.id).collect();
        for id in subs {
            let orphans = self.with_sub(id, false, |fs, s| {
                fs.st.range(&s.root, &K::new(0, T_ORPHAN, 0), &K::new(u64::MAX, T_ORPHAN, u64::MAX), usize::MAX, None)
            })?;
            for (k, _) in orphans.into_iter().filter(|(k, _)| k.typ == T_ORPHAN) {
                self.release(id, k.obj)?;
            }
        }
        Ok(())
    }

    // --------------------------------------------------- reflink and changes

    /// Make `dst` share all data of `src` (copy-on-write): no data is read or
    /// written.  Both files must be readable with the same key.
    pub fn reflink(&mut self, src_sub: u64, src: u64, dst_sub: u64, dst: u64) -> Result<()> {
        self.begin(32)?;
        self.load_sub(src_sub)?;
        self.load_sub(dst_sub)?;
        {
            let (a, b) = (self.subs.get(&src_sub).ok_or(Error::NotFound)?, self.subs.get(&dst_sub).ok_or(Error::NotFound)?);
            if src_sub != dst_sub && (a.encrypted() || b.encrypted()) {
                return Err(Error::Invalid); // different keys cannot share blocks
            }
            if a.encrypted() && a.key.is_none() || b.encrypted() && b.key.is_none() {
                return Err(Error::Locked);
            }
            if b.readonly() {
                return Err(Error::ReadOnly);
            }
        }
        let now = self.now;
        let mut a = self.subs.remove(&src_sub).ok_or(Error::NotFound)?;
        let mut b = if src_sub == dst_sub { None } else { Some(self.subs.remove(&dst_sub).ok_or(Error::NotFound)?) };
        let result = self.reflink_range_items(&mut a, b.as_mut(), src, 0, dst, 0, u64::MAX, now, true).map(|_| ());
        let dst_is_a = b.is_none();
        if let Some(b) = b.as_mut() {
            b.dirty = true;
        }
        if dst_is_a {
            a.dirty = true;
        }
        if let Some(b) = b {
            self.subs.insert(dst_sub, b);
        }
        self.subs.insert(src_sub, a);
        self.fail(result)
    }

    /// Share `len` bytes of `src` starting at `src_off` with `dst` at `dst_off`
    /// (both offsets on block boundaries).  Returns how many bytes were shared:
    /// possibly fewer than asked (the range is cut to whole blocks unless it
    /// ends at the end of `src` and becomes the end of `dst`); 0 means nothing
    /// could be shared and the caller should copy.
    pub fn reflink_range(&mut self, src_sub: u64, src: u64, src_off: u64, dst_sub: u64, dst: u64, dst_off: u64, len: u64) -> Result<u64> {
        if src_off % BS as u64 != 0 || dst_off % BS as u64 != 0 {
            return Err(Error::Invalid);
        }
        self.begin(len / BS as u64 / 4 + 32)?;
        self.load_sub(src_sub)?;
        self.load_sub(dst_sub)?;
        {
            let (a, b) = (self.subs.get(&src_sub).ok_or(Error::NotFound)?, self.subs.get(&dst_sub).ok_or(Error::NotFound)?);
            if src_sub != dst_sub && (a.encrypted() || b.encrypted()) {
                return Err(Error::Invalid);
            }
            if a.encrypted() && a.key.is_none() || b.encrypted() && b.key.is_none() {
                return Err(Error::Locked);
            }
            if b.readonly() {
                return Err(Error::ReadOnly);
            }
        }
        let now = self.now;
        let mut a = self.subs.remove(&src_sub).ok_or(Error::NotFound)?;
        let mut b = if src_sub == dst_sub { None } else { Some(self.subs.remove(&dst_sub).ok_or(Error::NotFound)?) };
        let result = self.reflink_range_items(&mut a, b.as_mut(), src, src_off, dst, dst_off, len, now, false);
        match b {
            Some(mut b) => {
                b.dirty = true;
                self.subs.insert(dst_sub, b);
            }
            None => a.dirty = true,
        }
        self.subs.insert(src_sub, a);
        self.fail(result)
    }

    /// `whole`: `dst` becomes a clone of all of `src` (its old contents are dropped first).
    #[allow(clippy::too_many_arguments)]
    fn reflink_range_items(&mut self, a: &mut Sub, b: Option<&mut Sub>, src: u64, src_off: u64, dst: u64, dst_off: u64, len: u64, now: u64, whole: bool) -> Result<u64> {
        let bs = BS as u64;
        let sino = self.iget(a, src)?;
        if sino.is_dir() {
            return Err(Error::IsDir);
        }
        let cross = b.is_some();
        let same_file = !cross && src == dst;
        if whole && same_file {
            return Ok(sino.size);
        }
        let mut n = if src_off >= sino.size { 0 } else { len.min(sino.size - src_off) };
        let (sb0, db0) = (src_off / bs, dst_off / bs);
        // The source extents are collected before the destination is touched.
        let exts = self.extents_in(a, src, sb0, sb0 + n.div_ceil(bs))?;
        // Another subvolume has its own tags: they travel with the blocks.
        let mut carried: Vec<Run> = Vec::new();
        if cross {
            for (f, e) in &exts {
                let (from, to) = ((*f).max(sb0), (f + e.n).min(sb0 + n.div_ceil(bs)));
                if from < to {
                    carried.push(Run::from_ptrs(&self.tags_get(a, e.disk + (from - f), to - from)?));
                }
            }
        }
        let d: &mut Sub = match b {
            Some(b) => b,
            None => a,
        };
        let mut dino = self.iget(d, dst)?;
        if dino.is_dir() {
            return Err(Error::IsDir);
        }
        if whole {
            self.drop_blocks_from(d, dst, 0)?;
            dino.size = 0;
        }
        // A partial last block can only be shared if it is the end of both files.
        if n % bs != 0 && (src_off + n < sino.size || dst_off + n < dino.size) {
            n -= n % bs;
        }
        if n == 0 {
            if whole {
                dino.mtime = now;
                dino.ctime = now;
                self.iput(d, dst, &mut dino)?;
            }
            return Ok(0);
        }
        let nb = n.div_ceil(bs);
        if same_file && sb0 < db0 + nb && db0 < sb0 + nb {
            return Err(Error::Invalid);
        }
        let mut new: Vec<(u64, Ext)> = Vec::new();
        for (first, e) in &exts {
            let (from, to) = ((*first).max(sb0), (first + e.n).min(sb0 + nb));
            if from >= to {
                continue;
            }
            let piece = Ext { disk: e.disk + (from - first), n: to - from };
            // Every shared block gets another owner, before the old destination blocks are dropped.
            self.st.alloc.inc_range(piece.disk, piece.n)?;
            new.push((db0 + (from - sb0), piece));
        }
        for run in &carried {
            self.tags_put(d, run)?;
        }
        self.replace_blocks(d, dst, db0, db0 + nb, new)?;
        dino.size = dino.size.max(dst_off + n);
        dino.mtime = now;
        dino.ctime = now;
        self.iput(d, dst, &mut dino)?;
        Ok(n)
    }

    /// Inodes changed after generation `txg` (`true` = deleted), the base of an
    /// incremental index of the file system.
    pub fn changed_since(&mut self, sub: u64, txg: u64) -> Result<Vec<(u64, bool)>> {
        self.with_sub(sub, false, |fs, s| {
            let items = fs.st.range(&s.root, &K::new(txg.saturating_add(1), T_CHANGE, 0), &K::new(u64::MAX, T_CHANGE, u64::MAX), usize::MAX, s.key.as_ref())?;
            Ok(items.into_iter().filter(|(k, _)| k.typ == T_CHANGE).map(|(k, v)| (k.off, !v.is_empty())).collect())
        })
    }

    /// Authentication tags of a file's data blocks: they change whenever the
    /// content does, so an indexer can skip unchanged blocks cheaply.
    pub fn data_tags(&mut self, sub: u64, ino: u64) -> Result<Vec<(u64, [u8; 16])>> {
        Ok(self.data_pointers(sub, ino)?.into_iter().map(|(blk, p)| (blk, p.tag)).collect())
    }

    /// (file block, pointer) of every stored block of a file.
    pub fn data_pointers(&mut self, sub: u64, ino: u64) -> Result<Vec<(u64, BlockPtr)>> {
        self.with_sub(sub, false, |fs, s| {
            let mut out = Vec::new();
            for (first, e) in fs.extents_in(s, ino, 0, u64::MAX)? {
                for (i, p) in fs.tags_get(s, e.disk, e.n)?.into_iter().enumerate() {
                    out.push((first + i as u64, p));
                }
            }
            Ok(out)
        })
    }

    /// The extents of a file: (first file block, first disk block, blocks).
    pub fn extents(&mut self, sub: u64, ino: u64) -> Result<Vec<(u64, u64, u64)>> {
        self.with_sub(sub, false, |fs, s| Ok(fs.extents_in(s, ino, 0, u64::MAX)?.into_iter().map(|(f, e)| (f, e.disk, e.n)).collect()))
    }

    /// Remove tags of blocks that no file of this subvolume uses any more.
    ///
    /// A tag is normally removed when its block is freed.  It is left behind
    /// when the block was still shared with a snapshot at the time this
    /// subvolume stopped using it; such tags are harmless (they are replaced
    /// when the block is reused) but take space.  Returns the number removed.
    pub fn gc_tags(&mut self, sub: u64) -> Result<u64> {
        self.begin(64)?;
        self.with_sub(sub, true, |fs, s| {
            let key = s.key;
            let all = fs.st.range(&s.root, &K::MIN, &K::MAX, usize::MAX, key.as_ref())?;
            let mut used: Vec<(u64, u64)> = Vec::new();
            let mut tagged: Vec<(u64, u64)> = Vec::new();
            for (k, v) in &all {
                match k.typ {
                    T_DATA => {
                        let e = Ext::decode(v)?;
                        used.push((e.disk, e.disk + e.n));
                    }
                    T_TAG if k.obj == TAG_OBJ => tagged.push((k.off, k.off + Run::decode(k.off, v)?.len() as u64)),
                    _ => {}
                }
            }
            // Merge the used ranges (shared blocks make them overlap), then search.
            used.sort();
            let mut merged: Vec<(u64, u64)> = Vec::new();
            for (from, to) in used {
                match merged.last_mut() {
                    Some(last) if from <= last.1 => last.1 = last.1.max(to),
                    _ => merged.push((from, to)),
                }
            }
            let is_used = |b: u64| {
                let i = merged.partition_point(|r| r.0 <= b);
                i > 0 && b < merged[i - 1].1
            };
            let mut removed = 0u64;
            for (from, to) in tagged {
                let mut stale_from: Option<u64> = None;
                for b in from..=to {
                    let stale = b < to && !is_used(b);
                    match (stale, stale_from) {
                        (true, None) => stale_from = Some(b),
                        (false, Some(st)) => {
                            fs.tags_cut(s, st, b - st)?;
                            removed += b - st;
                            stale_from = None;
                        }
                        _ => {}
                    }
                }
            }
            Ok(removed)
        })
    }

    pub fn sync(&mut self) -> Result<()> {
        self.commit()
    }

    pub fn current_generation(&self) -> u64 {
        self.sb.txg
    }
}
