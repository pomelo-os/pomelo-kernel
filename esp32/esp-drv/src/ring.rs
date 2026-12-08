// SPDX-License-Identifier: GPL-2.0-only
//! Fixed-capacity byte ring, no atomics (callers serialise).

pub struct Ring<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
}

impl<const N: usize> Default for Ring<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Ring<N> {
    pub const fn new() -> Self {
        Ring { buf: [0; N], head: 0, len: 0 }
    }
    pub const fn len(&self) -> usize {
        self.len
    }
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub const fn free(&self) -> usize {
        N - self.len
    }
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
    /// `false` if full (byte dropped).
    pub fn push(&mut self, b: u8) -> bool {
        if self.len >= N {
            return false;
        }
        let i = (self.head + self.len) % N;
        self.buf[i] = b;
        self.len += 1;
        true
    }
    pub fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let b = self.buf[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(b)
    }
    pub fn peek(&self) -> Option<u8> {
        if self.len == 0 { None } else { Some(self.buf[self.head]) }
    }
    /// Push as many as fit; returns the number accepted.
    pub fn push_slice(&mut self, s: &[u8]) -> usize {
        let n = s.len().min(self.free());
        for &b in &s[..n] {
            self.push(b);
        }
        n
    }
    pub fn pop_slice(&mut self, out: &mut [u8]) -> usize {
        let mut n = 0;
        while n < out.len() {
            match self.pop() {
                Some(b) => {
                    out[n] = b;
                    n += 1;
                }
                None => break,
            }
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wraps_and_bounds() {
        let mut r = Ring::<4>::new();
        assert_eq!(r.push_slice(&[1, 2, 3, 4, 5]), 4);
        assert!(!r.push(9));
        assert_eq!(r.pop(), Some(1));
        assert!(r.push(5));
        let mut o = [0u8; 8];
        assert_eq!(r.pop_slice(&mut o), 4);
        assert_eq!(&o[..4], &[2, 3, 4, 5]);
        assert_eq!(r.pop(), None);
        assert_eq!(r.free(), 4);
    }
}
