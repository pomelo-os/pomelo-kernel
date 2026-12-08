// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Flattened device tree (DTB) reader, written from the Devicetree Specification (v0.4, chapter 5).
//!
//! The blob comes from the boot loader and is treated as **untrusted input**: every offset and length is
//! checked against the slice, no arithmetic can overflow, nothing is allocated and nothing recurses.  A
//! malformed blob produces `Err`, never a panic and never an endless loop (every step of the token iterator
//! consumes at least four bytes of a bounded slice).  This file has no dependency on the kernel so that
//! `arm64/fuzz` can run it on the host.

const MAGIC: u32 = 0xd00d_feed;
const HEADER_LEN: usize = 40;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

/// Nesting deeper than this is refused (real trees are below 10).
pub const MAX_DEPTH: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Shorter than a header, or shorter than its own `totalsize`.
    Truncated,
    BadMagic,
    /// Not readable by a version 17 parser.
    BadVersion,
    /// A block lies (partly) outside the blob, or is misaligned.
    BadLayout,
    /// Unknown token in the structure block.
    BadToken,
    /// A node name or property runs past the end of its block.
    BadStruct,
    /// A property name offset points outside the strings block, or the name is not NUL terminated.
    BadString,
    /// END_NODE without BEGIN_NODE, nodes still open at FDT_END, or more than `MAX_DEPTH` levels.
    BadNesting,
    /// The device tree does not describe something the kernel needs (used by `platform`).
    Missing(&'static str),
    /// A property the kernel needs has an impossible value (used by `platform`).
    Invalid(&'static str),
}

pub fn be32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn be64(data: &[u8], off: usize) -> Option<u64> {
    Some(((be32(data, off)? as u64) << 32) | be32(data, off.checked_add(4)?)? as u64)
}

/// `totalsize` of the blob whose first bytes are `header` (to learn how much to map before `Fdt::new`).
pub fn total_size(header: &[u8]) -> Result<usize, Error> {
    if header.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    if be32(header, 0) != Some(MAGIC) {
        return Err(Error::BadMagic);
    }
    let total = be32(header, 4).ok_or(Error::Truncated)? as usize;
    if total < HEADER_LEN {
        return Err(Error::BadLayout);
    }
    Ok(total)
}

#[derive(Clone, Copy)]
pub struct Fdt<'a> {
    structs: &'a [u8],
    strings: &'a [u8],
    rsvmap: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub enum Token<'a> {
    /// A node starts; the name includes the unit address ("memory@40000000"), the root's name is empty.
    Begin(&'a [u8]),
    Prop(&'a [u8], &'a [u8]),
    End,
}

impl<'a> Fdt<'a> {
    pub fn new(blob: &'a [u8]) -> Result<Self, Error> {
        let total = total_size(blob)?;
        if total > blob.len() {
            return Err(Error::Truncated);
        }
        let blob = &blob[..total];
        let field = |i: usize| be32(blob, i * 4).map(|v| v as usize).ok_or(Error::Truncated);
        let (off_struct, off_strings, off_rsv) = (field(2)?, field(3)?, field(4)?);
        let (version, last_comp) = (field(5)?, field(6)?);
        let (size_strings, size_struct) = (field(8)?, field(9)?);
        if version < 17 || last_comp > 17 {
            return Err(Error::BadVersion);
        }
        let block = |off: usize, len: usize| -> Result<&'a [u8], Error> {
            let end = off.checked_add(len).ok_or(Error::BadLayout)?;
            if off < HEADER_LEN || end > total {
                return Err(Error::BadLayout);
            }
            Ok(&blob[off..end])
        };
        if off_struct % 4 != 0 || size_struct % 4 != 0 || off_rsv % 8 != 0 {
            return Err(Error::BadLayout);
        }
        let structs = block(off_struct, size_struct)?;
        let strings = block(off_strings, size_strings)?;
        // The reservation map has no length field: it ends at a (0, 0) entry, or at the end of the blob.
        let rsvmap = block(off_rsv, 0).map(|_| &blob[off_rsv..])?;
        Ok(Fdt { structs, strings, rsvmap })
    }

    /// The structure block as a stream of tokens.  After an `Err` the iterator is finished.
    pub fn tokens(&self) -> Tokens<'a> {
        Tokens { fdt: *self, pos: 0, depth: 0, done: false }
    }

    /// The memory reservation block: (address, size) pairs up to the terminating (0, 0).
    pub fn reservations(&self) -> impl Iterator<Item = (u64, u64)> + 'a {
        let map = self.rsvmap;
        (0..map.len() / 16)
            .map(move |i| (be64(map, i * 16).unwrap_or(0), be64(map, i * 16 + 8).unwrap_or(0)))
            .take_while(|&(a, s)| a != 0 || s != 0)
    }

    fn string(&self, off: usize) -> Result<&'a [u8], Error> {
        let tail = self.strings.get(off..).ok_or(Error::BadString)?;
        let len = tail.iter().position(|&b| b == 0).ok_or(Error::BadString)?;
        Ok(&tail[..len])
    }
}

pub struct Tokens<'a> {
    fdt: Fdt<'a>,
    pos: usize,
    depth: usize,
    done: bool,
}

impl<'a> Tokens<'a> {
    fn step(&mut self) -> Result<Option<Token<'a>>, Error> {
        let s = self.fdt.structs;
        loop {
            let tok = be32(s, self.pos).ok_or(Error::BadStruct)?;
            self.pos += 4;
            match tok {
                FDT_NOP => continue,
                FDT_BEGIN_NODE => {
                    let tail = &s[self.pos..];
                    let len = tail.iter().position(|&b| b == 0).ok_or(Error::BadStruct)?;
                    // The name, its NUL, padding to four bytes.
                    self.pos += (len + 4) & !3;
                    if self.depth >= MAX_DEPTH {
                        return Err(Error::BadNesting);
                    }
                    self.depth += 1;
                    return Ok(Some(Token::Begin(&tail[..len])));
                }
                FDT_END_NODE => {
                    if self.depth == 0 {
                        return Err(Error::BadNesting);
                    }
                    self.depth -= 1;
                    return Ok(Some(Token::End));
                }
                FDT_PROP => {
                    let len = be32(s, self.pos).ok_or(Error::BadStruct)? as usize;
                    let nameoff = be32(s, self.pos + 4).ok_or(Error::BadStruct)? as usize;
                    let start = self.pos + 8;
                    let end = start.checked_add(len).ok_or(Error::BadStruct)?;
                    let value = s.get(start..end).ok_or(Error::BadStruct)?;
                    self.pos = end.checked_add(3).ok_or(Error::BadStruct)? & !3;
                    if self.depth == 0 {
                        return Err(Error::BadNesting);
                    }
                    return Ok(Some(Token::Prop(self.fdt.string(nameoff)?, value)));
                }
                FDT_END => {
                    return if self.depth == 0 { Ok(None) } else { Err(Error::BadNesting) };
                }
                _ => return Err(Error::BadToken),
            }
        }
    }
}

impl<'a> Iterator for Tokens<'a> {
    type Item = Result<Token<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.step() {
            Ok(Some(t)) => Some(Ok(t)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Property value helpers.
// ---------------------------------------------------------------------------------------------------------------

/// A string property up to its first NUL (or the whole value if it has none).
pub fn cstr(value: &[u8]) -> &[u8] {
    let len = value.iter().position(|&b| b == 0).unwrap_or(value.len());
    &value[..len]
}

/// Does the string list `value` (NUL separated, as in `compatible`) contain `want`?
pub fn has_string(value: &[u8], want: &[u8]) -> bool {
    value.split(|&b| b == 0).any(|s| s == want)
}

/// A number of `cells` 32-bit cells at cell index `at`.  Only 0, 1 and 2 cells are meaningful here.
pub fn cells(value: &[u8], at: usize, cells: u32) -> Option<u64> {
    let off = at.checked_mul(4)?;
    match cells {
        0 => Some(0),
        1 => be32(value, off).map(u64::from),
        2 => be64(value, off),
        _ => None,
    }
}

/// Entry `index` of a `reg` property: (address, size) with the parent's `#address-cells` / `#size-cells`.
pub fn reg(value: &[u8], addr_cells: u32, size_cells: u32, index: usize) -> Option<(u64, u64)> {
    if !(1..=2).contains(&addr_cells) || size_cells > 2 {
        return None;
    }
    let per = (addr_cells + size_cells) as usize;
    let base = index.checked_mul(per)?;
    Some((cells(value, base, addr_cells)?, cells(value, base + addr_cells as usize, size_cells)?))
}
