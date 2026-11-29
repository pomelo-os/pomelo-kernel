//! Reader (and test-image writer) for the LVM2 on-disk format.
//!
//! Handles what Linux `pvcreate`/`vgcreate`/`lvcreate` write: the PV label in
//! the first four sectors, the metadata area header and its circular text
//! buffer, the volume-group description in LVM's text syntax, and the mapping
//! of logical-volume sectors to physical-volume sectors for `striped`
//! (including linear, i.e. one stripe) segments.  Mirror, RAID, thin, cache and
//! snapshot segments are recognised and reported as unsupported, never guessed.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod crc;
pub mod label;
pub mod map;
pub mod text;
pub mod write;

pub const SECTOR: u64 = 512;
