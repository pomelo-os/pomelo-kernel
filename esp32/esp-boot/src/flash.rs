// SPDX-License-Identifier: GPL-2.0-only
//! The boundary to the NOR-flash driver: `FlashDev` is what this crate consumes; the other agent's driver implements it.
//! `RamFlash` is a NOR-semantics RAM model for tests (erase -> 0xFF, programming can only clear bits).
use alloc::vec;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlashError {
    OutOfBounds,
    /// Erase range not aligned to the erase unit.
    Unaligned,
    /// Programming would need 0 -> 1 on a non-erased cell.
    NotErased,
    Io,
}

pub trait FlashDev {
    /// Total size in bytes.
    fn size(&self) -> u32;
    /// Erase granularity (4096 for the usual SPI NOR).
    fn erase_size(&self) -> u32 {
        4096
    }
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError>;
    /// Program bytes (target must be erased).
    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError>;
    /// Erase `len` bytes starting at `offset`; both must be multiples of `erase_size`.
    fn erase(&mut self, offset: u32, len: u32) -> Result<(), FlashError>;
}

pub struct RamFlash {
    pub data: Vec<u8>,
    pub reads: u64,
}

impl RamFlash {
    pub fn new(size: usize) -> Self {
        RamFlash { data: vec![0xFF; size], reads: 0 }
    }
    /// Test helper: store bytes ignoring NOR rules.
    pub fn load(&mut self, offset: usize, bytes: &[u8]) {
        let end = (offset + bytes.len()).min(self.data.len());
        if offset < end {
            self.data[offset..end].copy_from_slice(&bytes[..end - offset]);
        }
    }
}

fn range(off: u32, len: usize, size: usize) -> Result<(usize, usize), FlashError> {
    let s = off as usize;
    let e = s.checked_add(len).ok_or(FlashError::OutOfBounds)?;
    if e > size { Err(FlashError::OutOfBounds) } else { Ok((s, e)) }
}

impl FlashDev for RamFlash {
    fn size(&self) -> u32 {
        self.data.len() as u32
    }
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
        let (s, e) = range(offset, buf.len(), self.data.len())?;
        buf.copy_from_slice(&self.data[s..e]);
        self.reads += 1;
        Ok(())
    }
    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        let (s, e) = range(offset, data.len(), self.data.len())?;
        for (cell, &new) in self.data[s..e].iter().zip(data) {
            if new & !*cell != 0 {
                return Err(FlashError::NotErased);
            }
        }
        for (cell, &new) in self.data[s..e].iter_mut().zip(data) {
            *cell &= new;
        }
        Ok(())
    }
    fn erase(&mut self, offset: u32, len: u32) -> Result<(), FlashError> {
        let es = self.erase_size();
        if offset % es != 0 || len % es != 0 {
            return Err(FlashError::Unaligned);
        }
        let (s, e) = range(offset, len as usize, self.data.len())?;
        self.data[s..e].fill(0xFF);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nor_semantics() {
        let mut f = RamFlash::new(8192);
        f.write(0, &[0xF0]).unwrap();
        assert_eq!(f.write(0, &[0x0F]), Err(FlashError::NotErased)); // would need to set bits
        f.write(0, &[0x30]).unwrap(); // clearing more bits is fine
        let mut b = [0u8; 1];
        f.read(0, &mut b).unwrap();
        assert_eq!(b[0], 0x30);
        assert_eq!(f.erase(1, 4096), Err(FlashError::Unaligned));
        f.erase(0, 4096).unwrap();
        f.read(0, &mut b).unwrap();
        assert_eq!(b[0], 0xFF);
        assert_eq!(f.read(8191, &mut [0u8; 2]), Err(FlashError::OutOfBounds));
        assert_eq!(f.read(u32::MAX, &mut [0u8; 2]), Err(FlashError::OutOfBounds));
        assert_eq!(f.erase(4096, 8192), Err(FlashError::OutOfBounds));
    }
}
