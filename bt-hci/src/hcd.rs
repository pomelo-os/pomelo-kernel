// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! Broadcom/Cypress `.hcd` patchram files: a sequence of HCI command records, each `opcode(2, LE) length(1) data`.
//! Typical content: many Write_RAM (0xFC4C) records and a final Launch_RAM (0xFC4E).

use crate::{Error, cmd};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub opcode: u16,
    pub data: &'a [u8],
}

impl Record<'_> {
    /// The record as an H4 command packet.
    pub fn to_command(&self) -> Result<Vec<u8>, Error> {
        cmd::command(self.opcode, self.data)
    }
}

/// Iterator over the records; yields an `Err` (once, then ends) when the file is cut short.
pub struct Records<'a> {
    rest: &'a [u8],
}

pub fn records(file: &[u8]) -> Records<'_> {
    Records { rest: file }
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<Record<'a>, Error>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        if self.rest.len() < 3 {
            self.rest = &[];
            return Some(Err(Error::Truncated));
        }
        let opcode = u16::from_le_bytes([self.rest[0], self.rest[1]]);
        let len = self.rest[2] as usize;
        match self.rest.get(3..3 + len) {
            Some(data) => {
                self.rest = &self.rest[3 + len..];
                Some(Ok(Record { opcode, data }))
            }
            None => {
                self.rest = &[];
                Some(Err(Error::Truncated))
            }
        }
    }
}

/// Check a whole file up front: every record complete, at least one record, only vendor (OGF 0x3f) opcodes, and the
/// last one is Launch_RAM.  Returns the number of records.
pub fn validate(file: &[u8]) -> Result<usize, Error> {
    let mut n = 0;
    let mut last = 0u16;
    for r in records(file) {
        let r = r?;
        if r.opcode >> 10 != cmd::OGF_VENDOR {
            return Err(Error::Invalid("non-vendor record"));
        }
        last = r.opcode;
        n += 1;
    }
    if n == 0 {
        return Err(Error::Truncated);
    }
    if last != cmd::BCM_LAUNCH_RAM {
        return Err(Error::Invalid("no Launch_RAM at the end"));
    }
    Ok(n)
}
