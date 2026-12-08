// SPDX-License-Identifier: GPL-2.0-only
//! Typed MMIO abstraction.  Drivers are generic over [`Mmio`]; the kernel uses [`Hw`], tests use `mock::MockMmio`.

/// 32-bit register access at absolute addresses.  `&self` receivers: hardware registers are shared state and a mock uses
/// interior mutability.  Callers provide mutual exclusion (the kernel wraps drivers in IRQ-off critical sections).
pub trait Mmio {
    fn read32(&self, addr: usize) -> u32;
    fn write32(&self, addr: usize, val: u32);
    /// Read-modify-write: bits in `mask` take the value from `val`.
    fn modify(&self, addr: usize, mask: u32, val: u32) {
        let v = self.read32(addr);
        self.write32(addr, (v & !mask) | (val & mask));
    }
}

impl<T: Mmio + ?Sized> Mmio for &T {
    fn read32(&self, addr: usize) -> u32 {
        (**self).read32(addr)
    }
    fn write32(&self, addr: usize, val: u32) {
        (**self).write32(addr, val)
    }
}

/// Real volatile access.  Creating one is `unsafe` because every driver built on it will dereference raw device addresses.
#[derive(Clone, Copy, Debug)]
pub struct Hw(());

impl Hw {
    /// # Safety
    /// The caller must be running on the chip whose addresses the drivers are given (or on a host with those addresses
    /// backed by real memory, as the unit test does), and must serialise access to each peripheral.
    pub const unsafe fn new() -> Self {
        Hw(())
    }
}

impl Mmio for Hw {
    fn read32(&self, addr: usize) -> u32 {
        // SAFETY: `Hw::new` made the caller promise `addr` is a valid, 4-byte aligned device (or backing) address.
        // Unaligned addresses are rejected below rather than dereferenced.
        if addr & 3 != 0 {
            return 0;
        }
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }
    fn write32(&self, addr: usize, val: u32) {
        if addr & 3 != 0 {
            return;
        }
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
    }
}

/// `1 << n` (n < 32).
pub const fn bit(n: u32) -> u32 {
    1u32 << (n & 31)
}

/// A bitfield inside a 32-bit register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    pub shift: u32,
    pub width: u32,
}

impl Field {
    pub const fn new(shift: u32, width: u32) -> Self {
        Field { shift, width }
    }
    /// Mask in register position.
    pub const fn mask(self) -> u32 {
        if self.width >= 32 {
            u32::MAX
        } else if self.shift >= 32 {
            0
        } else {
            ((1u32 << self.width) - 1) << self.shift
        }
    }
    pub const fn get(self, reg: u32) -> u32 {
        if self.shift >= 32 { 0 } else { (reg & self.mask()) >> self.shift }
    }
    /// Return `reg` with the field replaced by `val` (truncated to the field width).
    pub const fn set(self, reg: u32, val: u32) -> u32 {
        if self.shift >= 32 {
            return reg;
        }
        (reg & !self.mask()) | ((val << self.shift) & self.mask())
    }
    /// Value in register position, for building a whole register.
    pub const fn val(self, val: u32) -> u32 {
        self.set(0, val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn field_ops() {
        let f = Field::new(4, 3);
        assert_eq!(f.mask(), 0x70);
        assert_eq!(f.set(0xFFFF_FFFF, 0), 0xFFFF_FF8F);
        assert_eq!(f.set(0, 0xFF), 0x70);
        assert_eq!(f.get(0x50), 5);
        assert_eq!(Field::new(0, 32).mask(), u32::MAX);
        assert_eq!(Field::new(40, 2).get(5), 0);
        assert_eq!(bit(31), 0x8000_0000);
    }
    #[test]
    fn hw_on_host_memory() {
        let mut cell = [0u32; 2];
        let hw = unsafe { Hw::new() };
        let a = cell.as_mut_ptr() as usize;
        hw.write32(a + 4, 0xdead_beef);
        assert_eq!(hw.read32(a + 4), 0xdead_beef);
        hw.modify(a + 4, 0xFF, 0x12);
        assert_eq!(cell[1], 0xdead_be12);
        assert_eq!(hw.read32(a + 1), 0); // unaligned: refused, no UB
    }
}
