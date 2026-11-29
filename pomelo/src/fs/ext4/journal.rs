// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! jbd2 recovery: replay committed transactions into their home locations.
//!
//! Supported: journal superblock v1/v2, descriptor/commit/revoke blocks,
//! 32- and 64-bit block numbers, checksum v2 and v3, escaped data blocks,
//! wrap-around.  Not supported (recovery is refused, the volume is mounted
//! read-only instead): external journals and fast commits.

use super::crc::crc32c;
use super::inode::*;
use super::util::*;
use super::*;
use crate::errno::*;

const JMAGIC: u32 = 0xC03B_3998;
const J_DESCRIPTOR: u32 = 1;
const J_COMMIT: u32 = 2;
const J_SB_V1: u32 = 3;
const J_SB_V2: u32 = 4;
const J_REVOKE: u32 = 5;

const JI_REVOKE: u32 = 1;
const JI_64BIT: u32 = 2;
const JI_ASYNC: u32 = 4;
const JI_CSUM2: u32 = 8;
const JI_CSUM3: u32 = 0x10;
const JI_FAST: u32 = 0x20;

const TAG_ESCAPE: u32 = 1;
const TAG_SAME_UUID: u32 = 2;
const TAG_LAST: u32 = 8;

pub struct Replayed {
    pub transactions: u32,
    pub blocks: u32,
}

struct J {
    di: Di,
    maxlen: u32,
    first: u32,
    sequence: u32,
    start: u32,
    incompat: u32,
    seed: u32,
    revoked: alloc::collections::BTreeMap<u64, u32>,
    end: u32,
    replayed_blocks: u32,
    tag_errors: u32,
}

fn tid_gt(x: u32, y: u32) -> bool {
    (x.wrapping_sub(y) as i32) > 0
}

impl J {
    fn csum_on(&self) -> bool {
        self.incompat & (JI_CSUM2 | JI_CSUM3) != 0
    }
    fn tag_bytes(&self) -> usize {
        if self.incompat & JI_CSUM3 != 0 {
            return 16;
        }
        let mut sz = 12;
        if self.incompat & JI_CSUM2 != 0 {
            sz += 2;
        }
        if self.incompat & JI_64BIT != 0 { sz } else { sz - 4 }
    }
    fn wrap(&self, b: u32) -> u32 {
        if b >= self.maxlen { b - (self.maxlen - self.first) } else { b }
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Pass {
    Scan,
    Revoke,
    Replay,
}

impl Fs {
    fn jread(&mut self, j: &J, n: u32, buf: &mut [u8]) -> Result<(), Errno> {
        let e = self.map_lookup(&j.di, n)?.ok_or(EIO)?;
        self.dev_read(e.p + (n - e.l) as u64, buf)
    }

    fn block_csum_ok(&self, j: &J, buf: &mut [u8], at: usize) -> bool {
        if !j.csum_on() {
            return true;
        }
        let provided = be32(buf, at);
        buf[at..at + 4].fill(0);
        let calc = crc32c(j.seed, buf);
        buf[at..at + 4].copy_from_slice(&provided.to_be_bytes());
        calc == provided
    }

    /// Replay the journal of this (writable) volume.
    pub fn journal_replay(&mut self) -> Result<Replayed, Errno> {
        if self.incompat & 0x8 != 0 {
            warn(format_args!("external journal: cannot recover"));
            return Err(EOPNOTSUPP);
        }
        let jino = le32(&self.sb, 0xE0);
        if jino == 0 {
            return Err(EIO);
        }
        let di = self.read_inode(jino)?;
        let jsize = self.di_size(&di) / self.bs as u64;
        let mut sbuf = zeroed(self.bs)?;
        let e0 = self.map_lookup(&di, 0)?.ok_or(EIO)?;
        self.dev_read(e0.p, &mut sbuf)?;
        let blocktype = be32(&sbuf, 4);
        if be32(&sbuf, 0) != JMAGIC || (blocktype != J_SB_V1 && blocktype != J_SB_V2) {
            warn(format_args!("journal superblock invalid"));
            return Err(EIO);
        }
        let maxlen = be32(&sbuf, 16);
        let first = be32(&sbuf, 20);
        let incompat = if blocktype == J_SB_V2 { be32(&sbuf, 40) } else { 0 };
        if be32(&sbuf, 12) as usize != self.bs || maxlen as u64 > jsize || first == 0 || first >= maxlen {
            warn(format_args!("journal superblock has bad geometry"));
            return Err(EIO);
        }
        if incompat & !(JI_REVOKE | JI_64BIT | JI_ASYNC | JI_CSUM2 | JI_CSUM3 | JI_FAST) != 0 || incompat & JI_FAST != 0 {
            warn(format_args!("journal features {:#x} not supported", incompat));
            return Err(EOPNOTSUPP);
        }
        if incompat & JI_CSUM2 != 0 && incompat & JI_CSUM3 != 0 {
            return Err(EIO);
        }
        let seed = crc32c(!0, &sbuf[48..64]);
        if incompat & (JI_CSUM2 | JI_CSUM3) != 0 {
            let provided = be32(&sbuf, 0xFC);
            let mut copy = sbuf[..1024].to_vec();
            copy[0xFC..0x100].fill(0);
            if crc32c(!0, &copy) != provided {
                warn(format_args!("journal superblock checksum mismatch"));
                return Err(EIO);
            }
        }
        let mut j = J {
            di,
            maxlen,
            first,
            sequence: be32(&sbuf, 24),
            start: be32(&sbuf, 28),
            incompat,
            seed,
            revoked: Default::default(),
            end: 0,
            replayed_blocks: 0,
            tag_errors: 0,
        };
        let mut done = Replayed { transactions: 0, blocks: 0 };
        if j.start != 0 {
            if j.start < j.first || j.start >= j.maxlen {
                warn(format_args!("journal start block {} out of range", j.start));
                return Err(EIO);
            }
            self.journal_pass(&mut j, Pass::Scan)?;
            self.journal_pass(&mut j, Pass::Revoke)?;
            self.journal_pass(&mut j, Pass::Replay)?;
            done.transactions = j.end.wrapping_sub(j.sequence);
            done.blocks = j.replayed_blocks;
            if j.tag_errors != 0 {
                warn(format_args!("journal: {} data blocks failed their checksum and were not replayed", j.tag_errors));
                return Err(EIO);
            }
        }
        // Mark the journal empty; the next sequence number follows the last one.
        let next = if j.start != 0 { j.end.wrapping_add(1) } else { j.sequence };
        put_be32(&mut sbuf, 24, next);
        put_be32(&mut sbuf, 28, 0);
        if incompat & (JI_CSUM2 | JI_CSUM3) != 0 {
            sbuf[0xFC..0x100].fill(0);
            let c = crc32c(!0, &sbuf[..1024]);
            put_be32(&mut sbuf, 0xFC, c);
        }
        self.dev_write(e0.p, &sbuf)?;
        Ok(done)
    }

    fn journal_pass(&mut self, j: &mut J, pass: Pass) -> Result<(), Errno> {
        let bs = self.bs;
        let mut next_id = j.sequence;
        let mut next_block = j.start;
        let mut buf = zeroed(bs)?;
        let mut data = zeroed(bs)?;
        let mut steps = 0u64;
        loop {
            steps += 1;
            if steps > j.maxlen as u64 + 8 {
                break;
            }
            if pass != Pass::Scan && !tid_gt(j.end, next_id) {
                break;
            }
            self.jread(j, next_block, &mut buf)?;
            next_block = j.wrap(next_block + 1);
            if be32(&buf, 0) != JMAGIC || be32(&buf, 8) != next_id {
                break;
            }
            match be32(&buf, 4) {
                J_DESCRIPTOR => {
                    if !self.block_csum_ok(j, &mut buf, bs - 4) {
                        warn(format_args!("journal descriptor block checksum mismatch"));
                        if pass == Pass::Scan {
                            break;
                        }
                        return Err(EIO);
                    }
                    let tb = j.tag_bytes();
                    let limit = bs - if j.csum_on() { 4 } else { 0 };
                    let mut off = 12;
                    while off + tb <= limit {
                        let v3 = j.incompat & JI_CSUM3 != 0;
                        let flags = if v3 { be32(&buf, off + 4) } else { be16(&buf, off + 6) as u32 };
                        let mut blk = be32(&buf, off) as u64;
                        if j.incompat & JI_64BIT != 0 {
                            blk |= (be32(&buf, off + 8) as u64) << 32;
                        }
                        let tag_csum = if v3 { be32(&buf, off + 12) } else { be16(&buf, off + 4) as u32 };
                        off += tb;
                        if flags & TAG_SAME_UUID == 0 {
                            off += 16;
                        }
                        let src = next_block;
                        next_block = j.wrap(next_block + 1);
                        if pass == Pass::Replay {
                            let revoked = j.revoked.get(&blk).is_some_and(|&rs| !tid_gt(next_id, rs));
                            if !revoked {
                                self.jread(j, src, &mut data)?;
                                let mut ok = true;
                                if j.csum_on() {
                                    let c = crc32c(crc32c(j.seed, &next_id.to_be_bytes()), &data);
                                    ok = if v3 { c == tag_csum } else { c as u16 as u32 == tag_csum };
                                }
                                if !ok {
                                    j.tag_errors += 1;
                                } else {
                                    if flags & TAG_ESCAPE != 0 {
                                        data[..4].copy_from_slice(&JMAGIC.to_be_bytes());
                                    }
                                    if blk < self.blocks_count {
                                        self.dev_write(blk, &data)?;
                                        j.replayed_blocks += 1;
                                    } else {
                                        warn(format_args!("journal block {} is outside the volume, skipped", blk));
                                    }
                                }
                            }
                        }
                        if flags & TAG_LAST != 0 {
                            break;
                        }
                    }
                }
                J_COMMIT => {
                    if pass == Pass::Scan && j.csum_on() {
                        let provided = be32(&buf, 16);
                        buf[16..20].fill(0);
                        let calc = crc32c(j.seed, &buf);
                        buf[16..20].copy_from_slice(&provided.to_be_bytes());
                        if calc != provided && j.incompat & JI_ASYNC == 0 {
                            warn(format_args!("journal commit block checksum mismatch: transaction {} ignored", next_id));
                            j.end = next_id;
                            return Ok(());
                        }
                    }
                    next_id = next_id.wrapping_add(1);
                }
                J_REVOKE => {
                    if !self.block_csum_ok(j, &mut buf, bs - 4) {
                        warn(format_args!("journal revoke block checksum mismatch"));
                        if pass == Pass::Scan {
                            break;
                        }
                        return Err(EIO);
                    }
                    if pass == Pass::Revoke {
                        let count = (be32(&buf, 12) as usize).min(bs);
                        let sz = if j.incompat & JI_64BIT != 0 { 8 } else { 4 };
                        let mut off = 16;
                        while off + sz <= count {
                            let b = if sz == 8 { (be32(&buf, off) as u64) << 32 | be32(&buf, off + 4) as u64 } else { be32(&buf, off) as u64 };
                            off += sz;
                            match j.revoked.get_mut(&b) {
                                Some(s) => {
                                    if tid_gt(next_id, *s) {
                                        *s = next_id;
                                    }
                                }
                                None => {
                                    j.revoked.insert(b, next_id);
                                }
                            }
                        }
                    }
                }
                _ => break,
            }
        }
        if pass == Pass::Scan {
            if j.end == 0 {
                j.end = next_id;
            }
        } else if j.end != next_id {
            warn(format_args!("journal passes disagree about the end ({} vs {})", j.end, next_id));
            return Err(EIO);
        }
        Ok(())
    }
}

fn be16(b: &[u8], o: usize) -> u16 {
    match b.get(o..o + 2) {
        Some(s) => u16::from_be_bytes([s[0], s[1]]),
        None => 0,
    }
}

fn put_be32(b: &mut [u8], o: usize, v: u32) {
    if let Some(s) = b.get_mut(o..o + 4) {
        s.copy_from_slice(&v.to_be_bytes());
    }
}
