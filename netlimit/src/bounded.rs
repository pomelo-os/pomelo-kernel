// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! A map with a hard capacity.  Inserting a new key into a full map evicts the entry with the smallest stamp (the
//! oldest) except an optionally protected key; the scan is O(capacity) and runs only on that path.  Lookups and updates of
//! existing keys are O(log n) with no allocation.

use alloc::collections::BTreeMap;

pub struct Bounded<K: Ord + Copy, V> {
    map: BTreeMap<K, (V, u64)>,
    cap: usize,
    pub evicted: u64,
}

impl<K: Ord + Copy, V> Bounded<K, V> {
    pub const fn new(cap: usize) -> Self {
        Bounded { map: BTreeMap::new(), cap, evicted: 0 }
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn cap(&self) -> usize {
        self.cap
    }
    pub fn get(&self, k: &K) -> Option<&V> {
        self.map.get(k).map(|e| &e.0)
    }
    pub fn stamp(&self, k: &K) -> Option<u64> {
        self.map.get(k).map(|e| e.1)
    }
    pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        self.map.get_mut(k).map(|e| &mut e.0)
    }
    pub fn remove(&mut self, k: &K) -> Option<V> {
        self.map.remove(k).map(|e| e.0)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V, u64)> {
        self.map.iter().map(|(k, e)| (k, &e.0, e.1))
    }
    /// Drop every entry whose stamp is older than `min_stamp`; returns how many.
    pub fn expire_before(&mut self, min_stamp: u64) -> usize {
        let n = self.map.len();
        self.map.retain(|_, e| e.1 >= min_stamp);
        n - self.map.len()
    }
    /// Insert or replace; returns the key evicted to make room, if any.  If every entry is protected (cap 1 and the
    /// protected key present) the insert of a new key is refused: `Err(())`.
    #[allow(clippy::result_unit_err)]
    pub fn insert(&mut self, k: K, v: V, stamp: u64, protect: Option<K>) -> Result<Option<K>, ()> {
        if let Some(e) = self.map.get_mut(&k) {
            *e = (v, stamp);
            return Ok(None);
        }
        let mut ev = None;
        if self.map.len() >= self.cap {
            let victim = self.map.iter().filter(|(kk, _)| Some(**kk) != protect).min_by_key(|(_, e)| e.1).map(|(kk, _)| *kk);
            let Some(vk) = victim else { return Err(()) };
            self.map.remove(&vk);
            self.evicted += 1;
            ev = Some(vk);
        }
        self.map.insert(k, (v, stamp));
        Ok(ev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_exceeds_cap_and_evicts_oldest_first() {
        let mut b: Bounded<u32, u8> = Bounded::new(4);
        for k in 0..4u32 {
            assert_eq!(b.insert(k, 0, 100 + k as u64, None), Ok(None));
        }
        assert_eq!(b.insert(10, 0, 200, None), Ok(Some(0)));
        assert_eq!(b.insert(11, 0, 201, None), Ok(Some(1)));
        // refreshing key 2 makes it young
        assert_eq!(b.insert(2, 9, 300, None), Ok(None));
        assert_eq!(b.insert(12, 0, 301, None), Ok(Some(3)));
        assert_eq!(b.insert(13, 0, 302, None), Ok(Some(10)));
        assert!(b.len() <= 4);
        assert_eq!(b.get(&2), Some(&9));
        assert_eq!(b.evicted, 4);
    }

    #[test]
    fn protected_key_survives() {
        let mut b: Bounded<u32, ()> = Bounded::new(3);
        b.insert(1, (), 1, Some(1)).unwrap(); // oldest, protected
        b.insert(2, (), 2, Some(1)).unwrap();
        b.insert(3, (), 3, Some(1)).unwrap();
        assert_eq!(b.insert(4, (), 4, Some(1)), Ok(Some(2)));
        assert!(b.get(&1).is_some());
        let mut one: Bounded<u32, ()> = Bounded::new(1);
        one.insert(1, (), 1, Some(1)).unwrap();
        assert_eq!(one.insert(2, (), 2, Some(1)), Err(()));
        assert_eq!(one.len(), 1);
    }

    #[test]
    fn flood_of_keys_stays_bounded() {
        let mut b: Bounded<u32, u32> = Bounded::new(128);
        for k in 0..100_000u32 {
            let _ = b.insert(k.wrapping_mul(2654435761), k, k as u64, None);
            assert!(b.len() <= 128);
        }
        assert_eq!(b.len(), 128);
        assert_eq!(b.evicted, 100_000 - 128);
    }

    #[test]
    fn expire() {
        let mut b: Bounded<u8, ()> = Bounded::new(10);
        for k in 0..10u8 {
            b.insert(k, (), k as u64 * 10, None).unwrap();
        }
        assert_eq!(b.expire_before(50), 5);
        assert_eq!(b.len(), 5);
    }
}
