// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
//! UART arithmetic shared by the kernels' PL011 transports.

/// PL011 baud rate divisors (IBRD, FBRD) for UART clock `clk_hz`: divisor = clk / (16 * baud) as 16.6 fixed point,
/// rounded.  `None` when the rate is zero, too fast for the clock, or the integer part does not fit 16 bits.
pub fn pl011_divisors(clk_hz: u32, baud: u32) -> Option<(u32, u32)> {
    if baud == 0 {
        return None;
    }
    let denom = 16u64 * baud as u64;
    // (clk * 64 + denom / 2) / denom = divisor * 64, rounded to nearest
    let x = (clk_hz as u64 * 64 + denom / 2) / denom;
    let (ibrd, fbrd) = (x >> 6, x & 63);
    if ibrd == 0 || ibrd > 0xffff || (ibrd == 0xffff && fbrd != 0) {
        return None;
    }
    Some((ibrd as u32, fbrd as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pl011_known_values() {
        // the PL011 TRM example: 3.6864 MHz clock, 115200 baud -> 2, 0
        assert_eq!(pl011_divisors(3_686_400, 115_200), Some((2, 0)));
        // Raspberry Pi 48 MHz UART clock
        assert_eq!(pl011_divisors(48_000_000, 115_200), Some((26, 3)));
        assert_eq!(pl011_divisors(48_000_000, 3_000_000), Some((1, 0)));
        assert_eq!(pl011_divisors(48_000_000, 921_600), Some((3, 16)));
    }

    #[test]
    fn pl011_limits() {
        assert_eq!(pl011_divisors(48_000_000, 0), None);
        assert_eq!(pl011_divisors(48_000_000, 4_000_000), None); // divisor < 1
        assert_eq!(pl011_divisors(u32::MAX, 1), None); // integer part over 16 bits
        assert!(pl011_divisors(48_000_000, 50).is_some());
    }
}
