# NOR flash: assumptions and limits

No NOR chip, ESP32 board or Raspberry Pi was used.  The behaviour model (`nor-sim`), the SFDP/opcode knowledge in
`spi-nor` and the ESP-IDF on-flash formats in `nor-part` come from memory of public datasheets (Winbond W25Q, GigaDevice
GD25Q, Macronix MX25L, JESD216) and of ESP-IDF source.  Everything below is therefore UNVERIFIED against hardware or
against the real ESP-IDF bootloader.  A passing test means "consistent with this model", nothing more.

## Simulator (`nor-sim`) model
1. Program is `new = old & data`, per byte; erase sets a whole unit to 0xFF.  No ECC, no cell-level effects, no program
   disturb, no over-erase, no retention loss.  Erase endurance is not modelled (counters only).
2. Page program wraps inside the 256-byte page and, when more than a page is sent, only the last `page` bytes survive
   (datasheet text for W25Q; other vendors may differ).
3. A "step" is one programmed byte or 1/16 of an erase.  A power cut lands between two steps; the interrupted step is
   either not applied (`Torn::Clean`) or half applied: a random subset of the 0-bits of that byte, or random bits of
   the slice returned to 1 (`Torn::Random`).  Real chips can also corrupt bytes that were not being written, or leave
   a half-erased sector with marginal cells that read differently over time.  Not modelled.
4. Programming is applied in address order.  Real page programs may latch in any order; nor-log re-checks that the
   tail of the active sector is blank (tested by a unit test, not by the power-cut sweeps).
5. Program time is a fixed duration after the data is applied; only erase progresses over time and can be suspended.
   Program suspend is not modelled.  Power cuts are step-based, not time-based.
6. Commands issued while busy are silently ignored (reads return `Err(Bus)` instead of garbage).  Quad commands without
   QE return `Err(Bus)` (a real chip would clock garbage).  Wrong dummy-clock counts return `Err(Bus)`.
7. WEL clears when a program/erase/WRSR starts (real chips clear it at completion).
8. BP/TB protection follows the W25Q table for BP=1..6 (top/bottom 1/64..1/2), BP>=7 = whole chip.  SEC and CMP bits,
   SRP/WP# hardware lock and OTP security registers are not modelled.  Macronix is modelled with 4 BP bits and the same
   table.
9. "Failed program/erase" injection: no change or half written/erased, status bit only if `flag_status` is on.
10. Read disturb is a bit-clear (1->0) in the neighbouring page every N reads; NOR rarely shows this, it is a stress knob.

## `spi-nor` assumptions
* SFDP: DWORD layouts (1-16) for density, erase types, read opcodes/dummy clocks, page size, suspend, deep power-down,
  quad-enable method and 4-byte entry/exit are taken from memory of JESD216; the least certain are the erase/chip-erase
  typical-time encodings (only used to size timeouts, with floors), DWORD14 deep-power-down fields and QER codes 3/5.
  Parsing is defensive (caps, checked arithmetic, `BadSfdp`), but a *lying* SFDP (valid-looking, wrong capacity) is
  trusted: the driver bounds-checks against the declared size.
* Mode bits of 1-4-4 / 1-2-2 reads are folded into the dummy-clock count; the driver never uses continuous-read mode
  (sends no mode byte pattern).  No DTR, no octal, no XIP.
* 4-byte addressing is by entering the mode (0xB7, optional WREN); 4-byte opcodes are not used.  `release()` exits the
  mode because ROM bootloaders expect 3-byte mode.
* Quad enable supports QER 1/5 (SR2 bit1 via 0x01, two bytes), 4 (0x31), 2 (SR1 bit 6).  QER 3 is `Unsupported` (quad
  falls back to dual/fast).
* Status polling uses 0x05 WIP only; flag-status (0x70/0x50) is checked only for chips that advertise it or are
  Micron-like table entries.  Timeouts are sums of requested `delay_us`, not wall-clock.
* Protection: SEC bit set => whole chip treated as protected (vendor tables differ).  The fallback `ProtectModel`
  for unknown chips is the W25Q one.
* Erase suspend/resume exposes the primitives plus `erase_begin/erase_poll`; program suspend is not used.  Suspend
  opcodes: from SFDP DWORD13; fallback table uses 0x75/0x7A (Macronix 0xB0/0x30).
* Fallback chip table (35 entries) is by (manufacturer, type, capacity) from memory, used only if SFDP is missing or bad.
  XMC and Micron share manufacturer 0x20; they are told apart by the type byte only.
* Not thread-safe, not interrupt-safe: callers serialise access (the kernel glue uses a lock).

## `nor-part` assumptions (ESP-IDF compatibility)
* Table at 0x8000, 32-byte entries (`AA 50`, type, subtype, offset, size, name[16], flags), MD5 entry `EB EB` + 14x FF +
  md5 of all preceding entry bytes.  App partitions 64 KB aligned, others 4 KB; offsets >= 0x9000.  From memory.
* otadata: 2 x 4 KB sectors, record `{seq, label[20], state, crc}`, crc = `crc32_le(0xFFFFFFFF, seq)` (ROM-style
  complemented CRC).  Slot = `(seq-1) % n`.  State values NEW=0, PENDING_VERIFY=1, VALID=2, INVALID=3, ABORTED=4,
  UNDEFINED=0xFFFFFFFF.  The real ESP-IDF bootloader was never run against these records.
* Deliberate differences: records are programmed state -> crc -> seq (seq last, so a record only becomes valid with its
  final word); unknown state words (a torn write) are never booted; `set_boot` refuses while the newest image is
  unconfirmed; the new record goes into the sector that does NOT hold the confirmed fallback.  A state change
  (NEW->PENDING_VERIFY->VALID) rewrites one sector; a power cut in that rewrite reverts to the previous image (safe
  direction, but a confirmation can be lost).  There is no third copy of otadata.
* The partition table itself is not power-fail atomic (single copy), like ESP-IDF.
* Subtype 0x90 (`SUB_DATA_NORLOG`) is a Pomelo extension, not an ESP-IDF value.
* Verification (hash/signature/header) is entirely the caller's `Verifier`; the crate only guarantees it is consulted
  for every boot candidate and before `set_boot`.

## `nor-log` assumptions and limits
* Atomicity unit: one record (CRC-last).  Batches: up to 8 records in one sector, visible only when the last arrives.
* Needs 3..=64 sectors of one store, erase unit >= 128 bytes, sector payload >= 4x the largest record.  Values up to
  `max_value` (u16, tests use 48), keys <= 64 bytes.
* Reads scan flash (no RAM index): `get` costs up to the whole area, GC liveness checks cost O(records x area).  Use small
  stores or several stores.  No allocation; bookkeeping is 840 bytes (measured, `Store<SimNor>` minus the sim); the
  tests run a full workload inside a 16 KiB thread stack in an optimised build (a bound, not a measurement of the
  minimum).
* Torn tails are skipped by closing the sector, there is no resynchronisation after a bad record: a bit flip inside
  the middle of a sector hides every later record of that sector (detected, never returned as data, but lost).
* Every write is read back (`Error::Verify` on mismatch), so silent program failures surface as errors.  Failed erases
  make a sector be skipped; there is no persistent bad-block table and such a sector is still counted as free.
* Invariant used by recovery: the free-sector count only reaches 0 inside a GC; seeing 0 at the start of a write means
  the newest sector is a half-built GC target and is dropped (`fix_reserve`).  This was found by the power-fail sweep
  (a torn GC target could otherwise wedge the store); other sequences violating the invariant (external corruption)
  could drop live data.
* A full store: `put` returns `NoSpace` after up to `2n+4` GC rounds (wear!); delete first.
* File layer: flat namespace, names 1..(max_key-9) printable ASCII, whole-file atomic replace, ranged read, no append,
  no directories, no rename.  Free space accounting: `Store::stats().free_bytes` excludes the GC reserve sector.
* Sequence numbers are u32; wrap after ~4e9 sector allocations is reported as `Overflow`, not handled.

## Test-coverage honesty
The power-fail sweeps cover one scripted workload per sweep (seeded random ops, 10 keys / 4 files), one geometry
(512-byte erase units, 6-8 sectors), byte-granular cuts with two tear models.  They do not cover multi-page pages
programmed out of order, real timing, or marginal cells.
