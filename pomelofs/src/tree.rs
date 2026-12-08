// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! The copy-on-write B-tree and the block store underneath it.
//!
//! Nodes are 4 KiB.  A tree is changed by copying the nodes on the path from
//! the root to the change into memory ("dirty" nodes); a commit writes them to
//! newly allocated blocks bottom-up, so each parent can store the tag of its
//! children (a Merkle tree).  Nodes that are already dirty are changed in place
//! for the rest of the transaction.  Blocks of the previous version are never
//! overwritten, which is what makes a commit atomic and snapshots free.
//!
//! Reference counts: a node reachable from several roots (after a snapshot)
//! has a count above one.  Copying such a node adds a reference to each of its
//! children; copying an unshared node *moves* the children's references to
//! the copy.  Items that point at blocks (file data, subvolume roots) are
//! recognised by their key type.

use crate::alloc_map::AllocMap;
use crate::block::{self, BlockPtr, Key, PTR_LEN};
use crate::disk::{BS, BlockIo};
use crate::error::{Error, Result};
use alloc::collections::{BTreeMap, BTreeSet};
// No pointer-width atomics (riscv32imc): Rc has the same API; the engine is single-threaded behind the fs lock.
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Arc;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Item key: ordered by object, type, offset.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct K {
    pub obj: u64,
    pub typ: u8,
    pub off: u64,
}

impl K {
    pub const MIN: K = K { obj: 0, typ: 0, off: 0 };
    pub const MAX: K = K { obj: u64::MAX, typ: u8::MAX, off: u64::MAX };

    pub fn new(obj: u64, typ: u8, off: u64) -> K {
        K { obj, typ, off }
    }

    fn encode(&self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.obj.to_le_bytes());
        out[8] = self.typ;
        out[9..17].copy_from_slice(&self.off.to_le_bytes());
    }

    fn decode(b: &[u8]) -> K {
        K { obj: u64::from_le_bytes(b[..8].try_into().unwrap()), typ: b[8], off: u64::from_le_bytes(b[9..17].try_into().unwrap()) }
    }
}

/// Key types whose values start with a [`BlockPtr`] to a data block / a tree root.
pub const T_DATA: u8 = 3;
pub const T_SUBVOL: u8 = 16;

pub const MAX_VALUE: usize = 1024;
const KEY_LEN: usize = 17;
const HDR: usize = 8;
const MAX_KIDS: usize = (BS - HDR) / (KEY_LEN + PTR_LEN);
const MAGIC: u16 = 0x4e50;
/// Nodes kept in memory after being read.
const CACHE_NODES: usize = 8192;
/// File data queued before it is sent to the device.
const DATA_BATCH_LIMIT: usize = 8 << 20;
/// A tree this deep is a damaged one (fan-out is at least 2, usually dozens).
const MAX_DEPTH: u32 = 40;

#[derive(Clone, Debug)]
pub enum Child {
    Disk(BlockPtr),
    Mem(usize),
}

#[derive(Clone, Debug, Default)]
pub struct Node {
    pub leaf: bool,
    pub keys: Vec<K>,
    pub vals: Vec<Vec<u8>>,
    pub kids: Vec<Child>,
}

impl Node {
    fn leaf_size(&self) -> usize {
        HDR + self.vals.iter().map(|v| KEY_LEN + 2 + v.len()).sum::<usize>()
    }

    fn encode(&self, out: &mut [u8; BS]) -> Result<()> {
        out.fill(0);
        out[..2].copy_from_slice(&MAGIC.to_le_bytes());
        out[2] = self.leaf as u8;
        out[4..6].copy_from_slice(&(self.keys.len() as u16).to_le_bytes());
        let mut at = HDR;
        if self.leaf {
            for (k, v) in self.keys.iter().zip(&self.vals) {
                if at + KEY_LEN + 2 + v.len() > BS {
                    return Err(Error::Corrupt);
                }
                k.encode(&mut out[at..]);
                out[at + KEY_LEN..at + KEY_LEN + 2].copy_from_slice(&(v.len() as u16).to_le_bytes());
                out[at + KEY_LEN + 2..at + KEY_LEN + 2 + v.len()].copy_from_slice(v);
                at += KEY_LEN + 2 + v.len();
            }
        } else {
            for (k, c) in self.keys.iter().zip(&self.kids) {
                let Child::Disk(p) = c else { return Err(Error::Corrupt) };
                k.encode(&mut out[at..]);
                p.encode(&mut out[at + KEY_LEN..]);
                at += KEY_LEN + PTR_LEN;
            }
        }
        Ok(())
    }

    fn decode(b: &[u8; BS]) -> Result<Node> {
        if u16::from_le_bytes([b[0], b[1]]) != MAGIC || b[2] > 1 {
            return Err(Error::Corrupt);
        }
        let leaf = b[2] == 1;
        let n = u16::from_le_bytes([b[4], b[5]]) as usize;
        let mut node = Node { leaf, ..Node::default() };
        let mut at = HDR;
        for _ in 0..n {
            if at + KEY_LEN > BS {
                return Err(Error::Corrupt);
            }
            let k = K::decode(&b[at..]);
            if node.keys.last().is_some_and(|last| *last >= k) {
                return Err(Error::Corrupt);
            }
            if leaf {
                if at + KEY_LEN + 2 > BS {
                    return Err(Error::Corrupt);
                }
                let len = u16::from_le_bytes([b[at + KEY_LEN], b[at + KEY_LEN + 1]]) as usize;
                if at + KEY_LEN + 2 + len > BS {
                    return Err(Error::Corrupt);
                }
                node.vals.push(b[at + KEY_LEN + 2..at + KEY_LEN + 2 + len].to_vec());
                at += KEY_LEN + 2 + len;
            } else {
                if at + KEY_LEN + PTR_LEN > BS {
                    return Err(Error::Corrupt);
                }
                node.kids.push(Child::Disk(BlockPtr::decode(&b[at + KEY_LEN..])));
                at += KEY_LEN + PTR_LEN;
            }
            node.keys.push(k);
        }
        if !leaf && node.keys.is_empty() {
            return Err(Error::Corrupt);
        }
        Ok(node)
    }
}

/// The root of one tree.
#[derive(Clone, Debug)]
pub enum Root {
    Empty,
    Disk(BlockPtr),
    Mem(usize),
}

fn child_index(keys: &[K], k: &K) -> usize {
    keys.partition_point(|x| x <= k).saturating_sub(1)
}

/// The disk blocks a leaf item refers to (a data run, a subvolume root), if any.
pub(crate) fn item_blocks(key: &K, val: &[u8]) -> Result<core::ops::Range<u64>> {
    match key.typ {
        T_DATA => {
            let e = crate::run::Ext::decode(val)?;
            Ok(e.disk..e.disk + e.n)
        }
        T_SUBVOL if val.len() >= PTR_LEN => {
            let b = BlockPtr::decode(val).block;
            Ok(b..b + 1)
        }
        _ => Ok(0..0),
    }
}

pub struct Store<D: BlockIo> {
    pub io: D,
    pub alloc: AllocMap,
    epoch: u32,
    counter: u64,
    nodes: Vec<Option<Node>>,
    free_ids: Vec<usize>,
    cache: BTreeMap<u64, Arc<Node>>,
    /// Blocks allocated in this transaction (not referenced by committed trees).
    pub fresh: BTreeSet<u64>,
    pub stats: Stats,
    pub plain: block::Plain,
    /// Node blocks written during one flush, submitted together.
    batch: Vec<(u64, [u8; BS])>,
    /// Sealed file data not yet sent to the device: first block -> whole blocks.
    /// Entries never overlap.  Everything here belongs to the open transaction.
    data_batch: BTreeMap<u64, Vec<u8>>,
    data_batch_bytes: usize,
}

#[derive(Default, Clone, Copy, Debug)]
pub struct Stats {
    pub node_reads: u64,
    pub node_writes: u64,
    pub data_reads: u64,
    pub data_writes: u64,
}

impl<D: BlockIo> Store<D> {
    pub fn new(io: D, alloc: AllocMap, epoch: u32) -> Store<D> {
        Store {
            io,
            alloc,
            epoch,
            counter: 0,
            nodes: Vec::new(),
            free_ids: Vec::new(),
            cache: BTreeMap::new(),
            fresh: BTreeSet::new(),
            stats: Stats::default(),
            plain: block::Plain::Fast,
            batch: Vec::new(),
            data_batch: BTreeMap::new(),
            data_batch_bytes: 0,
        }
    }

    pub fn set_epoch(&mut self, epoch: u32) {
        self.epoch = epoch;
        self.counter = 0;
    }

    /// Forget a cached node (its block is about to be read with another key).
    pub fn forget_cached(&mut self, block: u64) {
        self.cache.remove(&block);
    }

    pub fn forget_clean_cache(&mut self) {
        self.cache.clear();
    }

    pub fn dirty_nodes(&self) -> usize {
        self.nodes.len() - self.free_ids.len()
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..4].copy_from_slice(&self.epoch.to_le_bytes());
        n[4..].copy_from_slice(&self.counter.to_le_bytes());
        self.counter += 1;
        n
    }

    /// Drop every uncommitted change (after an error): the caller reloads state.
    pub fn forget_dirty(&mut self) {
        self.nodes.clear();
        self.free_ids.clear();
        self.cache.clear();
        self.fresh.clear();
        self.batch.clear();
        self.data_batch.clear();
        self.data_batch_bytes = 0;
    }

    fn new_node(&mut self, node: Node) -> usize {
        if let Some(id) = self.free_ids.pop() {
            self.nodes[id] = Some(node);
            id
        } else {
            self.nodes.push(Some(node));
            self.nodes.len() - 1
        }
    }

    fn drop_node(&mut self, id: usize) {
        self.nodes[id] = None;
        self.free_ids.push(id);
    }

    // --- reading -----------------------------------------------------------

    pub fn load(&mut self, ptr: &BlockPtr, key: Option<&Key>) -> Result<Arc<Node>> {
        if let Some(n) = self.cache.get(&ptr.block) {
            return Ok(n.clone());
        }
        let mut buf = [0u8; BS];
        self.io.read(ptr.block, &mut buf)?;
        self.stats.node_reads += 1;
        block::open(key, self.plain, ptr, &mut buf)?;
        let node = Arc::new(Node::decode(&buf)?);
        self.cache_insert(ptr.block, node.clone());
        Ok(node)
    }

    fn cache_insert(&mut self, block: u64, node: Arc<Node>) {
        if self.cache.len() >= CACHE_NODES {
            // Drop a quarter, starting after the block being added, instead of
            // everything: a scan then does not throw out the whole working set.
            let victims: Vec<u64> = self.cache.range(block..).chain(self.cache.range(..block)).map(|(b, _)| *b).take(CACHE_NODES / 4).collect();
            for b in victims {
                self.cache.remove(&b);
            }
        }
        self.cache.insert(block, node);
    }

    /// Read nodes that a scan is about to visit: neighbouring blocks in one request.
    fn prefetch(&mut self, ptrs: &mut Vec<BlockPtr>, key: Option<&Key>) -> Result<()> {
        ptrs.retain(|p| !self.cache.contains_key(&p.block));
        ptrs.sort_by_key(|p| p.block);
        let mut i = 0;
        while i < ptrs.len() {
            let mut j = i + 1;
            while j < ptrs.len() && ptrs[j].block == ptrs[j - 1].block + 1 && j - i < 64 {
                j += 1;
            }
            if j - i > 1 {
                let mut buf = alloc::vec![0u8; (j - i) * BS];
                self.io.read(ptrs[i].block, &mut buf)?;
                self.stats.node_reads += (j - i) as u64;
                for (n, p) in ptrs[i..j].iter().enumerate() {
                    let b: &mut [u8; BS] = (&mut buf[n * BS..(n + 1) * BS]).try_into().unwrap();
                    // A block that fails here is simply read (and reported) again later.
                    if block::open(key, self.plain, p, b).is_ok() {
                        if let Ok(node) = Node::decode(b) {
                            self.cache_insert(p.block, Arc::new(node));
                        }
                    }
                }
            }
            i = j;
        }
        Ok(())
    }

    /// A node for reading (clone of a dirty node or a cached clean one).
    fn peek(&mut self, c: &Child, key: Option<&Key>) -> Result<Arc<Node>> {
        match c {
            Child::Mem(id) => Ok(Arc::new(self.nodes[*id].clone().ok_or(Error::Corrupt)?)),
            Child::Disk(p) => self.load(p, key),
        }
    }

    pub fn get(&mut self, root: &Root, k: &K, key: Option<&Key>) -> Result<Option<Vec<u8>>> {
        let mut cur = match root {
            Root::Empty => return Ok(None),
            Root::Disk(p) => Child::Disk(*p),
            Root::Mem(id) => Child::Mem(*id),
        };
        for _ in 0..=MAX_DEPTH {
            let node = match &cur {
                Child::Mem(id) => {
                    // Avoid cloning whole dirty nodes on every lookup.
                    let n = self.nodes[*id].as_ref().ok_or(Error::Corrupt)?;
                    if n.leaf {
                        return Ok(n.keys.binary_search(k).ok().map(|i| n.vals[i].clone()));
                    }
                    let next = n.kids[child_index(&n.keys, k)].clone();
                    cur = next;
                    continue;
                }
                Child::Disk(p) => self.load(p, key)?,
            };
            if node.leaf {
                return Ok(node.keys.binary_search(k).ok().map(|i| node.vals[i].clone()));
            }
            cur = node.kids[child_index(&node.keys, k)].clone();
        }
        Err(Error::Corrupt)
    }

    /// The item with the greatest key that is `<= k`.
    pub fn floor(&mut self, root: &Root, k: &K, key: Option<&Key>) -> Result<Option<(K, Vec<u8>)>> {
        let start = match root {
            Root::Empty => return Ok(None),
            Root::Disk(p) => Child::Disk(*p),
            Root::Mem(id) => Child::Mem(*id),
        };
        self.floor_rec(&start, k, key, 0)
    }

    fn floor_rec(&mut self, c: &Child, k: &K, key: Option<&Key>, depth: u32) -> Result<Option<(K, Vec<u8>)>> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt);
        }
        fn in_leaf(keys: &[K], vals: &[Vec<u8>], k: &K) -> Option<(K, Vec<u8>)> {
            let i = keys.partition_point(|x| x <= k);
            (i > 0).then(|| (keys[i - 1], vals[i - 1].clone()))
        }
        // The child that can hold `k`, and the one before it (whose largest key is the answer if the first has none).
        let (here, before) = match c {
            Child::Mem(id) => {
                let n = self.nodes[*id].as_ref().ok_or(Error::Corrupt)?;
                if n.leaf {
                    return Ok(in_leaf(&n.keys, &n.vals, k));
                }
                let i = child_index(&n.keys, k);
                (n.kids[i].clone(), (i > 0).then(|| n.kids[i - 1].clone()))
            }
            Child::Disk(p) => {
                let n = self.load(p, key)?;
                if n.leaf {
                    return Ok(in_leaf(&n.keys, &n.vals, k));
                }
                let i = child_index(&n.keys, k);
                (n.kids[i].clone(), (i > 0).then(|| n.kids[i - 1].clone()))
            }
        };
        if let Some(found) = self.floor_rec(&here, k, key, depth + 1)? {
            return Ok(Some(found));
        }
        match before {
            Some(b) => self.floor_rec(&b, &K::MAX, key, depth + 1),
            None => Ok(None),
        }
    }

    /// Items with `lo <= key <= hi`, at most `limit`, in order.
    pub fn range(&mut self, root: &Root, lo: &K, hi: &K, limit: usize, key: Option<&Key>) -> Result<Vec<(K, Vec<u8>)>> {
        let mut out = Vec::new();
        let start = match root {
            Root::Empty => return Ok(out),
            Root::Disk(p) => Child::Disk(*p),
            Root::Mem(id) => Child::Mem(*id),
        };
        self.range_rec(&start, lo, hi, limit, key, &mut out, 0)?;
        Ok(out)
    }

    fn collect_leaf(keys: &[K], vals: &[Vec<u8>], lo: &K, hi: &K, limit: usize, out: &mut Vec<(K, Vec<u8>)>) -> bool {
        let from = keys.partition_point(|x| x < lo);
        for i in from..keys.len() {
            if keys[i] > *hi || out.len() >= limit {
                return false;
            }
            out.push((keys[i], vals[i].clone()));
        }
        out.len() < limit
    }

    fn range_rec(&mut self, c: &Child, lo: &K, hi: &K, limit: usize, key: Option<&Key>, out: &mut Vec<(K, Vec<u8>)>, depth: u32) -> Result<bool> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt);
        }
        // Only the children that can hold keys in [lo, hi] are visited, and an
        // in-memory node is read in place rather than copied.
        let kids: Vec<Child> = match c {
            Child::Mem(id) => {
                let n = self.nodes[*id].as_ref().ok_or(Error::Corrupt)?;
                if n.leaf {
                    return Ok(Self::collect_leaf(&n.keys, &n.vals, lo, hi, limit, out));
                }
                let first = child_index(&n.keys, lo);
                let last = n.keys.partition_point(|k| k <= hi).saturating_sub(1).max(first);
                n.kids[first..=last].to_vec()
            }
            Child::Disk(p) => {
                let n = self.load(p, key)?;
                if n.leaf {
                    return Ok(Self::collect_leaf(&n.keys, &n.vals, lo, hi, limit, out));
                }
                let first = child_index(&n.keys, lo);
                let last = n.keys.partition_point(|k| k <= hi).saturating_sub(1).max(first);
                n.kids[first..=last].to_vec()
            }
        };
        if kids.len() > 1 && limit > 1 {
            let mut want: Vec<BlockPtr> = kids.iter().take(64).filter_map(|c| if let Child::Disk(p) = c { Some(*p) } else { None }).collect();
            self.prefetch(&mut want, key)?;
        }
        for kid in &kids {
            if !self.range_rec(kid, lo, hi, limit, key, out, depth + 1)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // --- copy on write -----------------------------------------------------

    /// Make `child` a dirty in-memory node and return its id.
    fn make_mut(&mut self, child: &mut Child, key: Option<&Key>) -> Result<usize> {
        let ptr = match child {
            Child::Mem(id) => return Ok(*id),
            Child::Disk(p) => *p,
        };
        let node = self.load(&ptr, key)?;
        let shared = self.alloc.count(ptr.block) > 1;
        if shared {
            // The copy and the original both point at the children.
            if node.leaf {
                for (k, v) in node.keys.iter().zip(&node.vals) {
                    for b in item_blocks(k, v)? {
                        self.alloc.inc(b)?;
                    }
                }
            } else {
                for c in &node.kids {
                    if let Child::Disk(p) = c {
                        self.alloc.inc(p.block)?;
                    }
                }
            }
        }
        // Unshared: the references move to the copy.  Either way the old block
        // loses this tree's reference and is held until the commit completes.
        self.alloc.dec(ptr.block)?;
        self.cache.remove(&ptr.block);
        let id = self.new_node((*node).clone());
        *child = Child::Mem(id);
        Ok(id)
    }

    pub fn insert(&mut self, root: &mut Root, k: K, v: Vec<u8>, key: Option<&Key>) -> Result<()> {
        if v.len() > MAX_VALUE {
            return Err(Error::TooBig);
        }
        let mut top = match root {
            Root::Empty => {
                let id = self.new_node(Node { leaf: true, ..Node::default() });
                Child::Mem(id)
            }
            Root::Disk(p) => Child::Disk(*p),
            Root::Mem(id) => Child::Mem(*id),
        };
        let split = self.insert_rec(&mut top, k, v, key)?;
        let Child::Mem(mut id) = top else { return Err(Error::Corrupt) };
        if let Some((sk, sc)) = split {
            let first_key = self.nodes[id].as_ref().and_then(|n| n.keys.first().copied()).unwrap_or(K::MIN);
            id = self.new_node(Node { leaf: false, keys: alloc::vec![first_key, sk], vals: Vec::new(), kids: alloc::vec![Child::Mem(id), sc] });
        }
        *root = Root::Mem(id);
        Ok(())
    }

    fn insert_rec(&mut self, child: &mut Child, k: K, v: Vec<u8>, key: Option<&Key>) -> Result<Option<(K, Child)>> {
        let id = self.make_mut(child, key)?;
        let mut node = self.nodes[id].take().ok_or(Error::Corrupt)?;
        let result = self.insert_in(&mut node, k, v, key);
        let split = match result {
            Ok(s) => s,
            Err(e) => {
                self.nodes[id] = Some(node);
                return Err(e);
            }
        };
        let out = match split {
            None => None,
            Some(()) => {
                let right = if node.leaf {
                    // Split by bytes.
                    let total = node.leaf_size() - HDR;
                    let mut acc = 0;
                    let mut at = 0;
                    for (i, v) in node.vals.iter().enumerate() {
                        acc += KEY_LEN + 2 + v.len();
                        if acc * 2 >= total {
                            at = i + 1;
                            break;
                        }
                    }
                    let at = at.clamp(1, node.keys.len() - 1);
                    Node { leaf: true, keys: node.keys.split_off(at), vals: node.vals.split_off(at), kids: Vec::new() }
                } else {
                    let at = node.keys.len() / 2;
                    Node { leaf: false, keys: node.keys.split_off(at), vals: Vec::new(), kids: node.kids.split_off(at) }
                };
                let sk = right.keys[0];
                let rid = self.new_node(right);
                Some((sk, Child::Mem(rid)))
            }
        };
        self.nodes[id] = Some(node);
        Ok(out)
    }

    /// Returns Some(()) if the node is now too big and must be split.
    fn insert_in(&mut self, node: &mut Node, k: K, v: Vec<u8>, key: Option<&Key>) -> Result<Option<()>> {
        if node.leaf {
            match node.keys.binary_search(&k) {
                Ok(i) => node.vals[i] = v,
                Err(i) => {
                    node.keys.insert(i, k);
                    node.vals.insert(i, v);
                }
            }
            return Ok((node.leaf_size() > BS).then_some(()));
        }
        let i = child_index(&node.keys, &k);
        if k < node.keys[0] {
            node.keys[0] = k; // keep the first key a lower bound
        }
        let split = self.insert_rec(&mut node.kids[i], k, v, key)?;
        if let Some((sk, sc)) = split {
            node.keys.insert(i + 1, sk);
            node.kids.insert(i + 1, sc);
        }
        Ok((node.keys.len() > MAX_KIDS).then_some(()))
    }

    /// Remove an item; returns its value.
    pub fn remove(&mut self, root: &mut Root, k: &K, key: Option<&Key>) -> Result<Option<Vec<u8>>> {
        let mut top = match root {
            Root::Empty => return Ok(None),
            Root::Disk(p) => Child::Disk(*p),
            Root::Mem(id) => Child::Mem(*id),
        };
        // Do not copy the path for a key that is not there.
        if self.get(root, k, key)?.is_none() {
            return Ok(None);
        }
        let (removed, empty) = self.remove_rec(&mut top, k, key)?;
        let Child::Mem(mut id) = top else { return Err(Error::Corrupt) };
        if empty {
            self.drop_node(id);
            *root = Root::Empty;
            return Ok(removed);
        }
        // A root with a single child is replaced by that child.
        loop {
            let only = match self.nodes[id].as_ref() {
                Some(n) if !n.leaf && n.kids.len() == 1 => n.kids[0].clone(),
                _ => break,
            };
            let mut only = only;
            let cid = self.make_mut(&mut only, key)?;
            self.drop_node(id);
            id = cid;
        }
        *root = Root::Mem(id);
        Ok(removed)
    }

    fn remove_rec(&mut self, child: &mut Child, k: &K, key: Option<&Key>) -> Result<(Option<Vec<u8>>, bool)> {
        let id = self.make_mut(child, key)?;
        let mut node = self.nodes[id].take().ok_or(Error::Corrupt)?;
        let r = (|| -> Result<(Option<Vec<u8>>, bool)> {
            if node.leaf {
                return Ok(match node.keys.binary_search(k) {
                    Ok(i) => {
                        node.keys.remove(i);
                        let v = node.vals.remove(i);
                        (Some(v), node.keys.is_empty())
                    }
                    Err(_) => (None, false),
                });
            }
            let i = child_index(&node.keys, k);
            let (removed, empty) = self.remove_rec(&mut node.kids[i], k, key)?;
            if empty {
                if let Child::Mem(cid) = node.kids[i] {
                    self.drop_node(cid);
                }
                node.keys.remove(i);
                node.kids.remove(i);
            }
            Ok((removed, node.keys.is_empty()))
        })();
        self.nodes[id] = Some(node);
        r
    }

    // --- committing --------------------------------------------------------

    /// Write every dirty node of the tree; afterwards `root` is a disk pointer.
    pub fn flush(&mut self, root: &mut Root, key: Option<&Key>) -> Result<()> {
        // File data first: a data block freed and reused for a node in this
        // transaction must receive the node last.
        self.flush_data()?;
        if let Root::Mem(id) = root {
            let ptr = self.flush_node(*id, key)?;
            *root = Root::Disk(ptr);
        }
        self.submit()
    }

    /// Write the collected node blocks, neighbouring blocks in one request.
    fn submit(&mut self) -> Result<()> {
        let mut batch = core::mem::take(&mut self.batch);
        batch.sort_by_key(|(b, _)| *b);
        let mut i = 0;
        while i < batch.len() {
            let mut j = i + 1;
            while j < batch.len() && batch[j].0 == batch[j - 1].0 + 1 && j - i < 256 {
                j += 1;
            }
            let mut buf = Vec::with_capacity((j - i) * BS);
            for (_, b) in &batch[i..j] {
                buf.extend_from_slice(b);
            }
            self.io.write(batch[i].0, &buf)?;
            i = j;
        }
        Ok(())
    }

    fn flush_node(&mut self, id: usize, key: Option<&Key>) -> Result<BlockPtr> {
        let mut node = self.nodes[id].take().ok_or(Error::Corrupt)?;
        if !node.leaf {
            for c in node.kids.iter_mut() {
                if let Child::Mem(cid) = *c {
                    match self.flush_node(cid, key) {
                        Ok(p) => *c = Child::Disk(p),
                        Err(e) => {
                            self.nodes[id] = Some(node);
                            return Err(e);
                        }
                    }
                }
            }
        }
        let mut buf = [0u8; BS];
        node.encode(&mut buf)?;
        let block = self.alloc.alloc(1)?;
        self.fresh.insert(block);
        let nonce = self.next_nonce();
        let tag = block::seal(key, self.plain, block, &nonce, &mut buf);
        self.batch.push((block, buf));
        self.stats.node_writes += 1;
        // Written in pieces of up to 1 MiB while the tree is flushed (a commit can have thousands of dirty nodes:
        // one batch of all of them was a single 32 MiB allocation, which a small machine cannot always give).
        // Everything is still before the superblock, which is written after the final device flush.
        if self.batch.len() >= 256 {
            if let Err(e) = self.submit() {
                self.nodes[id] = Some(node);
                return Err(e);
            }
        }
        let ptr = BlockPtr { block, nonce, tag };
        self.cache.remove(&block);
        self.drop_node(id);
        // Keep the clean node readable without going back to the disk.
        let mut clean = node;
        for c in clean.kids.iter_mut() {
            let _ = c;
        }
        self.cache_insert(block, Arc::new(clean));
        Ok(ptr)
    }

    // --- freeing whole trees -----------------------------------------------

    /// Drop a tree's reference to its root; free what is no longer referenced.
    pub fn free_tree(&mut self, root: &Root, key: Option<&Key>) -> Result<()> {
        match root {
            Root::Empty => Ok(()),
            Root::Disk(p) => self.free_ptr(p, key, true, 0),
            Root::Mem(_) => Err(Error::Invalid),
        }
    }

    fn free_ptr(&mut self, ptr: &BlockPtr, key: Option<&Key>, is_node: bool, depth: u32) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt);
        }
        if !is_node {
            return self.drop_data(ptr);
        }
        // Read before dropping: once the count reaches zero the block is held,
        // but its contents are still intact until the commit.
        let shared = self.alloc.count(ptr.block) > 1;
        if shared {
            self.alloc.dec(ptr.block)?;
            return Ok(());
        }
        let node = self.load(ptr, key)?;
        self.alloc.dec(ptr.block)?;
        self.cache.remove(&ptr.block);
        if node.leaf {
            for (k, v) in node.keys.iter().zip(&node.vals) {
                if k.typ == T_DATA {
                    for b in item_blocks(k, v)? {
                        self.drop_block(b)?;
                    }
                }
            }
        } else {
            for c in &node.kids {
                if let Child::Disk(p) = c {
                    self.free_ptr(p, key, true, depth + 1)?;
                }
            }
        }
        Ok(())
    }

    /// Drop one reference to a data block.
    pub fn drop_data(&mut self, ptr: &BlockPtr) -> Result<()> {
        self.drop_block(ptr.block).map(|_| ())
    }

    /// Drop one reference to a block; true if nothing references it any more.
    pub fn drop_block(&mut self, block: u64) -> Result<bool> {
        if self.fresh.contains(&block) && self.alloc.count(block) == 1 {
            self.fresh.remove(&block);
            self.alloc.dec_fresh(block)?;
            return Ok(true);
        }
        self.alloc.dec(block)
    }

    // --- data blocks -------------------------------------------------------

    /// Remove blocks `[start, start + n)` from the queue (they are about to be queued anew).
    fn batch_cut(&mut self, start: u64, n: u64) {
        // Entries that overlap: the one beginning before `start`, and those beginning inside the range.
        let mut hit: Vec<u64> = self.data_batch.range(start..start + n).map(|(k, _)| *k).collect();
        if let Some((k, v)) = self.data_batch.range(..start).next_back() {
            if k + (v.len() / BS) as u64 > start {
                hit.push(*k);
            }
        }
        for k in hit {
            let old = self.data_batch.remove(&k).unwrap_or_default();
            self.data_batch_bytes -= old.len();
            let end = k + (old.len() / BS) as u64;
            if k < start {
                let left = old[..((start - k) as usize) * BS].to_vec();
                self.data_batch_bytes += left.len();
                self.data_batch.insert(k, left);
            }
            if end > start + n {
                let right = old[((start + n - k) as usize) * BS..].to_vec();
                self.data_batch_bytes += right.len();
                self.data_batch.insert(start + n, right);
            }
        }
    }

    /// Queue `buf` (whole blocks) for disk block `start`.  Small buffers that
    /// follow a queued one directly are appended to it, up to 1 MiB: many small
    /// writes then share one buffer and one device request.  Big ones are kept
    /// as they are (no copy).
    fn batch_adopt(&mut self, start: u64, buf: Vec<u8>) {
        let n = (buf.len() / BS) as u64;
        self.batch_cut(start, n);
        self.data_batch_bytes += buf.len();
        if n < 16 {
            let prev = self.data_batch.range(..start).next_back().map(|(k, v)| (*k, v.len())).filter(|(k, len)| k + (len / BS) as u64 == start && len + buf.len() <= 256 * BS);
            if let Some((k, _)) = prev {
                self.data_batch.get_mut(&k).expect("entry just seen").extend_from_slice(&buf);
                return;
            }
        }
        self.data_batch.insert(start, buf);
    }

    /// Queue sealed blocks for the device, replacing anything queued for the same blocks.
    fn batch_put(&mut self, start: u64, buf: &[u8]) -> Result<()> {
        self.batch_adopt(start, buf.to_vec());
        self.batch_limit()
    }

    fn batch_limit(&mut self) -> Result<()> {
        if self.data_batch_bytes > DATA_BATCH_LIMIT {
            self.flush_data()?;
        }
        Ok(())
    }

    /// Send queued file data to the device: neighbouring buffers are gathered
    /// into requests of up to 1 MiB without copying them together.
    pub fn flush_data(&mut self) -> Result<()> {
        if self.data_batch.is_empty() {
            return Ok(());
        }
        let batch = core::mem::take(&mut self.data_batch);
        self.data_batch_bytes = 0;
        let mut entries: Vec<(u64, Vec<u8>)> = batch.into_iter().collect();
        let mut i = 0;
        while i < entries.len() {
            let mut j = i + 1;
            let mut blocks = entries[i].1.len() / BS;
            while j < entries.len() && entries[j].0 == entries[j - 1].0 + (entries[j - 1].1.len() / BS) as u64 && blocks + entries[j].1.len() / BS <= 256 {
                blocks += entries[j].1.len() / BS;
                j += 1;
            }
            if j - i == 1 {
                // A buffer of its own goes to the device without waiting for it to finish.
                let buf = core::mem::take(&mut entries[i].1);
                self.io.write_async(entries[i].0, buf)?;
            } else {
                let bufs: Vec<Vec<u8>> = entries[i..j].iter_mut().map(|e| core::mem::take(&mut e.1)).collect();
                self.io.write_async_gather(entries[i].0, bufs)?;
            }
            i = j;
        }
        Ok(())
    }

    /// Write one block of file data to newly allocated storage.
    pub fn write_data(&mut self, key: Option<&Key>, plain: &[u8; BS]) -> Result<BlockPtr> {
        let block = self.alloc.alloc(1)?;
        self.fresh.insert(block);
        self.put_data(key, block, plain)
    }

    /// Write several blocks of file data to consecutive new disk blocks, as one
    /// or (if the disk is fragmented) several runs.
    pub fn write_data_run(&mut self, key: Option<&Key>, blocks: &[[u8; BS]]) -> Result<Vec<crate::run::Run>> {
        let pages: Vec<&[u8]> = blocks.iter().map(|b| &b[..]).collect();
        self.write_data_pages(key, &pages, BS)
    }

    /// Like [`write_data_run`](Self::write_data_run), from page-sized slices:
    /// the data is copied exactly once, into the buffer that goes to the device.
    /// Only `last_len` bytes of the last page are used (the rest is zero).
    pub fn write_data_pages(&mut self, key: Option<&Key>, pages: &[&[u8]], last_len: usize) -> Result<Vec<crate::run::Run>> {
        let n = pages.len();
        if n == 0 || last_len == 0 || last_len > BS || pages.iter().any(|p| p.len() != BS) {
            return Err(Error::Invalid);
        }
        let start = match self.alloc.alloc(n as u64) {
            Ok(s) => s,
            Err(Error::NoSpace) if n > 1 => {
                let (a, b) = pages.split_at(n / 2);
                let mut runs = self.write_data_pages(key, a, BS)?;
                runs.extend(self.write_data_pages(key, b, last_len)?);
                return Ok(runs);
            }
            Err(e) => return Err(e),
        };
        let mut run = crate::run::Run { block: start, nonces: Vec::with_capacity(n), tags: Vec::with_capacity(n) };
        // Nonces first (they come from `self`), then each page is copied once, into
        // the buffer that will go to the device (never zero-filled first), and
        // sealed in place.
        for i in 0..n {
            self.fresh.insert(start + i as u64);
            let nonce = self.next_nonce();
            run.nonces.push(nonce);
        }
        let mut out: Vec<u8> = Vec::with_capacity(n * BS);
        let plain = self.plain;
        let fast_plain = key.is_none() && plain == block::Plain::Fast;
        // Encrypted and SHA-256 volumes seal many blocks here: one vector-state switch for the whole run.
        let seal_all = |out: &mut Vec<u8>, run: &mut crate::run::Run| -> Result<()> {
        for (i, p) in pages.iter().enumerate() {
            let len = if i + 1 == n { last_len } else { BS };
            if fast_plain && len == BS {
                // Unencrypted volume, whole page: copy and hash in one pass, straight into the buffer.
                let src: &[u8; BS] = (*p).try_into().map_err(|_| Error::Invalid)?;
                let dst = &mut out.spare_capacity_mut()[..BS];
                // Safety: `dst` is BS bytes of spare capacity; copy_hash128 initialises all of them,
                // and only then is the length extended.
                let dst: &mut core::mem::MaybeUninit<[u8; BS]> = unsafe { &mut *(dst.as_mut_ptr() as *mut core::mem::MaybeUninit<[u8; BS]>) };
                let t0 = block::prof::now();
                let tag = crate::crypto::fasthash::copy_hash128(start + i as u64, src, dst);
                block::prof::add(&block::prof::SEAL_CYCLES, &block::prof::SEAL_CALLS, t0);
                unsafe { out.set_len((i + 1) * BS) };
                run.tags.push(tag);
                continue;
            }
            out.extend_from_slice(&p[..len]);
            out.resize((i + 1) * BS, 0); // only the tail of a short last page
            let b: &mut [u8; BS] = (&mut out[i * BS..(i + 1) * BS]).try_into().unwrap();
            run.tags.push(block::seal(key, plain, start + i as u64, &run.nonces[i], b));
        }
        Ok(())
        };
        if fast_plain {
            seal_all(&mut out, &mut run)?;
        } else {
            crate::crypto::simd::batch(|| seal_all(&mut out, &mut run))?;
        }
        self.batch_adopt(start, out);
        self.stats.data_writes += n as u64;
        self.batch_limit()?;
        Ok(alloc::vec![run])
    }

    /// Write file data over a block this transaction already owns exclusively.
    pub fn rewrite_data(&mut self, key: Option<&Key>, old: &BlockPtr, plain: &[u8; BS]) -> Result<Option<BlockPtr>> {
        if self.fresh.contains(&old.block) && self.alloc.count(old.block) == 1 {
            return Ok(Some(self.put_data(key, old.block, plain)?));
        }
        Ok(None)
    }

    fn put_data(&mut self, key: Option<&Key>, block: u64, plain: &[u8; BS]) -> Result<BlockPtr> {
        let mut buf = *plain;
        let nonce = self.next_nonce();
        let tag = block::seal(key, self.plain, block, &nonce, &mut buf);
        self.batch_put(block, &buf)?;
        self.stats.data_writes += 1;
        Ok(BlockPtr { block, nonce, tag })
    }

    /// The queued (not yet written) contents of `block`, if any.
    fn queued(&self, block: u64) -> Option<&[u8]> {
        let (k, v) = self.data_batch.range(..=block).next_back()?;
        let i = (block - k) as usize;
        v.get(i * BS..(i + 1) * BS)
    }

    /// Read and verify consecutive pointers; physically adjacent blocks go to
    /// the device in one request.
    pub fn read_data(&mut self, key: Option<&Key>, ptrs: &[BlockPtr], out: &mut [u8]) -> Result<()> {
        let mut i = 0;
        while i < ptrs.len() {
            // Data still queued in this transaction is taken from the queue.
            if !self.data_batch.is_empty() {
                if let Some(q) = self.queued(ptrs[i].block) {
                    let b: &mut [u8; BS] = (&mut out[i * BS..(i + 1) * BS]).try_into().unwrap();
                    b.copy_from_slice(q);
                    block::open(key, self.plain, &ptrs[i], b)?;
                    i += 1;
                    continue;
                }
            }
            let mut j = i + 1;
            while j < ptrs.len() && ptrs[j].block == ptrs[j - 1].block + 1 && (j - i) < 256 && (self.data_batch.is_empty() || self.queued(ptrs[j].block).is_none()) {
                j += 1;
            }
            let chunk = &mut out[i * BS..j * BS];
            self.io.read(ptrs[i].block, chunk)?;
            self.stats.data_reads += (j - i) as u64;
            let plain = self.plain;
            crate::crypto::simd::batch(|| -> Result<()> {
                for (n, p) in ptrs[i..j].iter().enumerate() {
                    let b: &mut [u8; BS] = (&mut chunk[n * BS..(n + 1) * BS]).try_into().unwrap();
                    block::open(key, plain, p, b)?;
                }
                Ok(())
            })?;
            i = j;
        }
        Ok(())
    }

    /// Like [`read_data`](Self::read_data) for several independent pieces `(pointers, output)`: the runs of all
    /// of them go to the device together (several requests in flight), then every block is verified.
    pub fn read_data_many(&mut self, key: Option<&Key>, jobs: &mut [(&[BlockPtr], &mut [u8])]) -> Result<()> {
        let plain = self.plain;
        let mut reqs: Vec<(u64, &mut [u8])> = Vec::new();
        let mut metas: Vec<&[BlockPtr]> = Vec::new();
        for (ptrs, out) in jobs.iter_mut() {
            if out.len() != ptrs.len() * BS {
                return Err(Error::Invalid);
            }
            let mut rest: &mut [u8] = &mut **out;
            let mut i = 0;
            while i < ptrs.len() {
                // Data still queued in this transaction is taken from the queue.
                if !self.data_batch.is_empty() {
                    if let Some(q) = self.queued(ptrs[i].block) {
                        let (head, tail) = core::mem::take(&mut rest).split_at_mut(BS);
                        let b: &mut [u8; BS] = head.try_into().map_err(|_| Error::Invalid)?;
                        b.copy_from_slice(q);
                        block::open(key, plain, &ptrs[i], b)?;
                        rest = tail;
                        i += 1;
                        continue;
                    }
                }
                let mut j = i + 1;
                while j < ptrs.len() && ptrs[j].block == ptrs[j - 1].block + 1 && (j - i) < 256 && (self.data_batch.is_empty() || self.queued(ptrs[j].block).is_none()) {
                    j += 1;
                }
                let (head, tail) = core::mem::take(&mut rest).split_at_mut((j - i) * BS);
                reqs.push((ptrs[i].block, head));
                metas.push(&ptrs[i..j]);
                rest = tail;
                i = j;
            }
        }
        if !reqs.is_empty() {
            self.io.read_many(&mut reqs)?;
            self.stats.data_reads += reqs.iter().map(|r| (r.1.len() / BS) as u64).sum::<u64>();
        }
        crate::crypto::simd::batch(|| -> Result<()> {
            for ((_, buf), ptrs) in reqs.iter_mut().zip(metas) {
                for (n, p) in ptrs.iter().enumerate() {
                    let b: &mut [u8; BS] = (&mut buf[n * BS..(n + 1) * BS]).try_into().map_err(|_| Error::Invalid)?;
                    block::open(key, plain, p, b)?;
                }
            }
            Ok(())
        })
    }

    pub fn flush_device(&mut self) -> Result<()> {
        self.io.flush()
    }

    /// Visit every item of a tree (for fsck); `f(key, value)`.
    pub fn walk(&mut self, root: &Root, key: Option<&Key>, f: &mut dyn FnMut(&K, &[u8]) -> Result<()>) -> Result<()> {
        let start = match root {
            Root::Empty => return Ok(()),
            Root::Disk(p) => Child::Disk(*p),
            Root::Mem(id) => Child::Mem(*id),
        };
        self.walk_rec(&start, key, f, 0)
    }

    fn walk_rec(&mut self, c: &Child, key: Option<&Key>, f: &mut dyn FnMut(&K, &[u8]) -> Result<()>, depth: u32) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt);
        }
        let node = self.peek(c, key)?;
        if node.leaf {
            for (k, v) in node.keys.iter().zip(&node.vals) {
                f(k, v)?;
            }
        } else {
            for c in node.kids.iter() {
                self.walk_rec(c, key, f, depth + 1)?;
            }
        }
        Ok(())
    }

    /// Every block a tree occupies (nodes only), for fsck.
    pub fn tree_blocks(&mut self, root: &Root, key: Option<&Key>, out: &mut Vec<u64>) -> Result<()> {
        if let Root::Disk(p) = root {
            self.blocks_rec(p, key, out, 0)?;
        }
        Ok(())
    }

    fn blocks_rec(&mut self, p: &BlockPtr, key: Option<&Key>, out: &mut Vec<u64>, depth: u32) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt);
        }
        out.push(p.block);
        let node = self.load(p, key)?;
        if !node.leaf {
            for c in &node.kids {
                if let Child::Disk(cp) = c {
                    self.blocks_rec(cp, key, out, depth + 1)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::{Lcg, MemDisk};
    use alloc::collections::BTreeMap;

    fn store() -> Store<MemDisk> {
        let io = MemDisk::new(16384);
        Store::new(io, AllocMap::format(16384), 1)
    }

    fn val(i: u64) -> Vec<u8> {
        alloc::vec![(i & 0xff) as u8; (i % 200) as usize + 1]
    }

    #[test]
    fn insert_get_remove_against_model() {
        for key in [None, Some([7u8; 32])] {
            let mut s = store();
            let mut root = Root::Empty;
            let mut model: BTreeMap<K, Vec<u8>> = BTreeMap::new();
            let mut rng = Lcg(42);
            for step in 0..6000u64 {
                let k = K::new(rng.below(40), rng.below(3) as u8, rng.below(300));
                match rng.below(10) {
                    0..=5 => {
                        let v = val(rng.next());
                        s.insert(&mut root, k, v.clone(), key.as_ref()).unwrap();
                        model.insert(k, v);
                    }
                    6..=8 => {
                        let a = s.remove(&mut root, &k, key.as_ref()).unwrap();
                        assert_eq!(a, model.remove(&k), "step {step}");
                    }
                    _ => {
                        // Commit now and then so that disk-resident nodes get copied.
                        s.flush(&mut root, key.as_ref()).unwrap();
                        s.alloc.finish_commit();
                        s.fresh.clear();
                    }
                }
                if step % 97 == 0 {
                    let probe = K::new(rng.below(41), rng.below(4) as u8, rng.below(301));
                    let want = model.range(..=probe).next_back().map(|(k, v)| (*k, v.clone()));
                    assert_eq!(s.floor(&root, &probe, key.as_ref()).unwrap(), want, "floor at step {step}");
                }
                if step % 500 == 0 {
                    for (k, v) in model.iter() {
                        assert_eq!(s.get(&root, k, key.as_ref()).unwrap().as_ref(), Some(v));
                    }
                    let all = s.range(&root, &K::MIN, &K::MAX, usize::MAX, key.as_ref()).unwrap();
                    let want: Vec<_> = model.iter().map(|(k, v)| (*k, v.clone())).collect();
                    assert_eq!(all, want);
                }
            }
            s.flush(&mut root, key.as_ref()).unwrap();
            let all = s.range(&root, &K::MIN, &K::MAX, usize::MAX, key.as_ref()).unwrap();
            assert_eq!(all.len(), model.len());
        }
    }

    #[test]
    fn damaged_nodes_never_panic() {
        let mut r = Lcg(5);
        // Random bytes, and valid nodes with a few random bytes changed.
        let mut good = Node { leaf: true, ..Node::default() };
        for i in 0..40 {
            good.keys.push(K::new(1, 1, i));
            good.vals.push(val(i));
        }
        let mut buf = [0u8; BS];
        good.encode(&mut buf).unwrap();
        for _ in 0..20000 {
            let mut b = buf;
            for _ in 0..1 + r.below(6) {
                b[r.below(BS as u64) as usize] = r.next() as u8;
            }
            if r.below(4) == 0 {
                for x in b.iter_mut() {
                    *x = r.next() as u8;
                }
            }
            let _ = Node::decode(&b);
        }
    }

    #[test]
    fn wrong_key_and_tampering_are_detected() {
        let mut s = store();
        let mut root = Root::Empty;
        let key = [9u8; 32];
        for i in 0..50 {
            s.insert(&mut root, K::new(1, 1, i), val(i), Some(&key)).unwrap();
        }
        s.flush(&mut root, Some(&key)).unwrap();
        s.cache.clear();
        assert_eq!(s.get(&root, &K::new(1, 1, 3), Some(&[1u8; 32])), Err(Error::Auth));
        assert_eq!(s.get(&root, &K::new(1, 1, 3), None), Err(Error::Auth));
        let Root::Disk(p) = root.clone() else { panic!() };
        s.io.data[p.block as usize * BS + 100] ^= 1;
        assert_eq!(s.get(&root, &K::new(1, 1, 3), Some(&key)), Err(Error::Auth));
    }
}
