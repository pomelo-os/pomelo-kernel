// SPDX-License-Identifier: GPL-2.0-only
//! A small flat file layer on the key-value store: names, sizes, whole-file atomic replace, ranged reads, removal and
//! listing.
//!
//! Layout in the store: `F<name>` -> `{generation u32, size u32}` (the commit record) and `C<generation u32><idx u32><name>` ->
//! one data chunk.  A write puts all chunks of a new generation first and commits with a single meta record, so a
//! power cut leaves either the complete old file or the complete new one; orphaned chunks are deleted by
//! [`Fs::cleanup`] (run at mount).

use crate::store::{Config, LiveCursor, Store, MAX_KEY};
use nor_core::{Error, NorFlash, Result};

pub const MAX_CHUNK: usize = 256;
const META: u8 = b'F';
const CHUNK: u8 = b'C';
const CHUNK_PREFIX: usize = 9;

#[derive(Clone, Copy, Debug)]
pub struct FsConfig {
    pub store: Config,
    /// Bytes per data chunk, 1..=256 and <= `store.max_value`.
    pub chunk: u16,
}

pub struct Fs<F: NorFlash> {
    kv: Store<F>,
    chunk: usize,
    name_max: usize,
}

fn meta_key(name: &[u8], out: &mut [u8; MAX_KEY]) -> usize {
    out[0] = META;
    out[1..1 + name.len()].copy_from_slice(name);
    1 + name.len()
}

fn chunk_key(name: &[u8], gn: u32, idx: u32, out: &mut [u8; MAX_KEY]) -> usize {
    out[0] = CHUNK;
    out[1..5].copy_from_slice(&gn.to_le_bytes());
    out[5..9].copy_from_slice(&idx.to_le_bytes());
    out[9..9 + name.len()].copy_from_slice(name);
    9 + name.len()
}

impl<F: NorFlash> Fs<F> {
    /// Mount the store and remove chunks orphaned by an interrupted write or removal.
    pub fn mount(flash: F, cfg: FsConfig) -> Result<Self> {
        if cfg.chunk == 0 || cfg.chunk as usize > MAX_CHUNK || cfg.chunk > cfg.store.max_value {
            return Err(Error::InvalidArg);
        }
        let kv = Store::mount(flash, cfg.store)?;
        let name_max = (cfg.store.max_key as usize).saturating_sub(CHUNK_PREFIX);
        if name_max == 0 {
            return Err(Error::InvalidArg);
        }
        let mut fs = Fs { kv, chunk: cfg.chunk as usize, name_max };
        fs.cleanup()?;
        Ok(fs)
    }
    pub fn store(&mut self) -> &mut Store<F> {
        &mut self.kv
    }
    pub fn into_flash(self) -> F {
        self.kv.into_flash()
    }
    pub fn name_max(&self) -> usize {
        self.name_max
    }

    fn check_name(&self, name: &[u8]) -> Result<()> {
        if name.is_empty() || name.len() > self.name_max || name.iter().any(|&b| !(0x21..0x7F).contains(&b)) {
            return Err(Error::InvalidArg);
        }
        Ok(())
    }

    fn meta(&mut self, name: &[u8]) -> Result<Option<(u32, u32)>> {
        let mut k = [0u8; MAX_KEY];
        let kl = meta_key(name, &mut k);
        let mut v = [0u8; 8];
        match self.kv.get(&k[..kl], &mut v) {
            Ok(Some(8)) => Ok(Some((u32::from_le_bytes([v[0], v[1], v[2], v[3]]), u32::from_le_bytes([v[4], v[5], v[6], v[7]])))),
            Ok(None) => Ok(None),
            Ok(Some(_)) => Err(Error::Corrupt),
            // value longer than 8 bytes => InvalidArg from get: not one of ours
            Err(Error::InvalidArg) => Err(Error::Corrupt),
            Err(e) => Err(e),
        }
    }

    fn nchunks(&self, size: u32) -> u32 {
        (size as usize).div_ceil(self.chunk) as u32
    }

    /// File size, `None` if absent.
    pub fn size(&mut self, name: &[u8]) -> Result<Option<u32>> {
        self.check_name(name)?;
        Ok(self.meta(name)?.map(|m| m.1))
    }

    /// Read up to `buf.len()` bytes at `off`; returns the number of bytes read (0 at or past the end).
    pub fn read(&mut self, name: &[u8], off: u32, buf: &mut [u8]) -> Result<usize> {
        self.check_name(name)?;
        let (gn, size) = self.meta(name)?.ok_or(Error::NotFound)?;
        if off >= size {
            return Ok(0);
        }
        let n = buf.len().min((size - off) as usize);
        let mut done = 0;
        let mut tmp = [0u8; MAX_CHUNK];
        let mut k = [0u8; MAX_KEY];
        while done < n {
            let pos = off as usize + done;
            let idx = (pos / self.chunk) as u32;
            let within = pos % self.chunk;
            let expect = (size as usize - idx as usize * self.chunk).min(self.chunk);
            let kl = chunk_key(name, gn, idx, &mut k);
            match self.kv.get(&k[..kl], &mut tmp)? {
                Some(len) if len == expect => {}
                _ => return Err(Error::Corrupt),
            }
            let take = (expect - within).min(n - done);
            buf[done..done + take].copy_from_slice(&tmp[within..within + take]);
            done += take;
        }
        Ok(n)
    }

    /// Create or atomically replace a file.
    pub fn write(&mut self, name: &[u8], data: &[u8]) -> Result<()> {
        self.check_name(name)?;
        let size = u32::try_from(data.len()).map_err(|_| Error::InvalidArg)?;
        let old = self.meta(name)?;
        let gn = old.map_or(1, |o| o.0.wrapping_add(1).max(1));
        let mut k = [0u8; MAX_KEY];
        let mut written = 0u32;
        for (i, c) in data.chunks(self.chunk).enumerate() {
            let kl = chunk_key(name, gn, i as u32, &mut k);
            if let Err(e) = self.kv.put(&k[..kl], c) {
                self.drop_chunks(name, gn, written); // best effort, orphans are cleaned at mount anyway
                return Err(e);
            }
            written += 1;
        }
        let mut mk = [0u8; MAX_KEY];
        let ml = meta_key(name, &mut mk);
        let mut v = [0u8; 8];
        v[0..4].copy_from_slice(&gn.to_le_bytes());
        v[4..8].copy_from_slice(&size.to_le_bytes());
        if let Err(e) = self.kv.put(&mk[..ml], &v) {
            self.drop_chunks(name, gn, written);
            return Err(e);
        }
        if let Some((ogen, osz)) = old {
            self.drop_chunks(name, ogen, self.nchunks(osz));
        }
        Ok(())
    }

    fn drop_chunks(&mut self, name: &[u8], gn: u32, n: u32) {
        let mut k = [0u8; MAX_KEY];
        for i in 0..n {
            let kl = chunk_key(name, gn, i, &mut k);
            if self.kv.delete(&k[..kl]).is_err() {
                break;
            }
        }
    }

    /// Remove a file (`NotFound` if absent).  The meta record goes first: a cut leaves the file gone, chunks orphaned.
    pub fn remove(&mut self, name: &[u8]) -> Result<()> {
        self.check_name(name)?;
        let (gn, size) = self.meta(name)?.ok_or(Error::NotFound)?;
        let mut k = [0u8; MAX_KEY];
        let kl = meta_key(name, &mut k);
        self.kv.delete(&k[..kl])?;
        self.drop_chunks(name, gn, self.nchunks(size));
        Ok(())
    }

    /// Call `f` with the name of every file.
    pub fn list(&mut self, mut f: impl FnMut(&[u8])) -> Result<u32> {
        let mut n = 0;
        self.kv.for_each_live(|k, _| {
            if k[0] == META && k.len() > 1 {
                f(&k[1..]);
                n += 1;
            }
        })?;
        Ok(n)
    }

    /// Delete chunk records that no committed file refers to (interrupted write/remove).  Returns how many.
    pub fn cleanup(&mut self) -> Result<u32> {
        let mut removed = 0;
        'restart: loop {
            let mut cur = LiveCursor::default();
            let mut key = [0u8; MAX_KEY];
            while let Some((kl, _)) = self.kv.live_next(&mut cur, &mut key)? {
                let k = &key[..kl];
                let orphan = match k[0] {
                    CHUNK if kl > CHUNK_PREFIX => {
                        let gn = u32::from_le_bytes([k[1], k[2], k[3], k[4]]);
                        let idx = u32::from_le_bytes([k[5], k[6], k[7], k[8]]);
                        let mut nm = [0u8; MAX_KEY];
                        let nl = kl - CHUNK_PREFIX;
                        nm[..nl].copy_from_slice(&k[CHUNK_PREFIX..]);
                        match self.meta(&nm[..nl]) {
                            Ok(Some((g, size))) => g != gn || idx >= self.nchunks(size),
                            Ok(None) => true,
                            Err(Error::Corrupt) => true,
                            Err(e) => return Err(e),
                        }
                    }
                    CHUNK => true,
                    META => false,
                    _ => false,
                };
                if orphan {
                    let kc = key;
                    self.kv.delete(&kc[..kl])?;
                    removed += 1;
                    continue 'restart;
                }
            }
            return Ok(removed);
        }
    }
}
