# RV32 portability audit (ESP32-C3 / C5 / C6 / P4)

Scope: the hardware-independent crates in the top level of the tree. Targets: `riscv32imc-unknown-none-elf` (ESP32-C3: no atomics, no `AtomicU32`),
`riscv32imac-` (C5/C6: 32-bit atomics, **no** `AtomicU64`), `riscv32imafc-` (P4: single-precision FPU), plus `aarch64-unknown-none-softfloat` and
`x86_64-unknown-none` as regression targets. `usize` is 32 bits on all three RISC-V targets.

Tools (all in this tree, all offline and deterministic):

* `tools/cross-check.sh [crate...]` builds every crate for the five targets in parallel and prints the table (about 5 s). Exit status is non-zero on any FAIL.
* `rv32/run.sh [filter]` runs hostile-input tests on an emulated 32-bit RV32IMC core (`rv32/emu/rv32emu.c`, a 300-line user-mode emulator
  that gcc builds in a second; `rv32/harness` is a `no_std` test binary with overflow checks ON). No 32-bit host target is installed (no
  `i686-*`, no qemu-riscv), so this is the only way here to execute real 32-bit `usize` code. It also reports each test's stack high-water mark.
* `tools/stack-frames.sh` lists the largest stack frames per crate (parsed from `--emit=asm`); `tools/footprint.sh` measures flash/RAM.
* `patches/<crate>.patch` (`patch -p1` from the tree root) carry every source change; each was dry-run against the original tree.

## 1. Build matrix (after the fixes; before: 7 of 75 cells failed)

```
crate         rv32imc   rv32imac  rv32imafc aarch64   x86_64
bt-hci        OK        OK        OK        OK        OK
cred-core     OK(was FAIL on imc: AtomicU32::compare_exchange)
emmc-proto    OK  fuse-proto OK  i2c-core OK  ir-decode OK  netlimit OK  nmea OK  ntfs-ro OK  sd-proto OK  squashfs-ro OK  touch-proto OK  wifi-fullmac OK
pomelofs      OK(was FAIL on all 3 riscv: AtomicU64, AtomicUsize, alloc::sync)
tpm2          OK(was FAIL on all 3 riscv: depends on pomelofs)
```
75/75 cells build (`tools/cross-check.sh`, dev profile). The arm64 kernel (`pomelo/arm64`, release) still builds (36 s; no warning points into the changed crates; total warning count not compared with the original).
Not built: the x86_64 kernel (`pomelo/`, needs the initramfs bundle that is not in this tree), so the pomelofs change is verified only by the pomelofs host tests and
the x86_64-unknown-none lib build.

Host baseline `cargo test` (counts sum all "test result" lines incl. doc-tests): bt-hci 22, cred-core 7, emmc-proto 16, fuse-proto 8, i2c-core 10, ir-decode 16,
netlimit 24, nmea 18, ntfs-ro 16, pomelofs 59, sd-proto 35, squashfs-ro 31, touch-proto 17, tpm2 4, wifi-fullmac 49 = 330, 0 failed.

## 2. Classification

Reusable on ESP32 as is (no atomics, no floats, no `u128`; all `no_std + alloc`, no `unsafe` in the parsers):

| crate | notes |
|---|---|
| nmea | GPS NMEA over UART. Pure integer. Works on C3. |
| ir-decode | NEC/RC-5/RC-6/Sony from RMT edge durations. `f64` appears only in a test. |
| bt-hci | H4 framing, HCI commands/events, BCM patchram. Useful with an external UART controller; the C3/C6 on-chip BLE uses VHCI (same packets, no H4 byte). |
| i2c-core | bus trait + SMBus emulation (BSC / DesignWare state machines are irrelevant on ESP32 but cost nothing: generic code). |
| touch-proto | Goodix GT9xx / FT5x06 over I2C + multitouch tracker + calibration. Needs `I2cBus`. |
| cred-core | needed a change (below); now OK everywhere. On C3 each counter op masks interrupts (about 10 cycles) instead of a lock-free RMW. |
| netlimit | token buckets, SYN cookies, ARP policy; only useful if the firmware runs its own IP stack (smoltcp users get these from there). |

Need changes (done in this tree) or adaptation:

* cred-core, pomelofs, tpm2: atomics (below).
* sd-proto, emmc-proto: pure protocol over a `Host` trait, they build and fuzz clean, but ESP32-C3/C6 have no SD/MMC host controller (only S3 and P4 do); on C3 they would need an SPI-mode host, which these crates do not implement. Reusable on **P4** (SDMMC host) as is.
* pomelofs / tpm2: build on all RISC-V targets now, but the engine wants MBs of heap for its caches and a block device; meaningful only on P4 with PSRAM. `prof` counters are compiled out where `AtomicU64` is missing, and the tree cache uses `Rc` instead of `Arc` when there are no pointer-width atomics.

Irrelevant on ESP32 (builds, but no use):

* ntfs-ro, squashfs-ro (squashfs is the only plausible one: read-only rootfs from flash on P4/C6, but its xz and zstd decoders use large tables and about 14 KB of stack in the measured fuzz, `Huff::new` alone is a 2032-byte frame), fuse-proto (needs a userspace server), wifi-fullmac (Broadcom CYW43455 over SDIO; ESP32 radios are on-chip and driven by Espressif's closed blob; P4 has no radio: it talks to a C6 with the esp-hosted protocol, not SDPCM).

## 3. What was changed (all behaviour-preserving on the existing targets)

| crate | change | evidence |
|---|---|---|
| cred-core | `src/portable.rs`: re-exports `core::sync::atomic::AtomicU32` when `target_has_atomic = "32"`, otherwise an interrupt-masking (`csrrci mstatus`) fallback; compile error on other no-atomic architectures. | imc build OK; host test of the fallback logic added (`emulated_matches_native_semantics`). Not run on real riscv hardware; the CSR sequence only executes in the emulator as "csr reads 0". |
| pomelofs | same shim for `AtomicBool/AtomicUsize` (simd.rs); `prof` counters become no-ops without `AtomicU64`; `Arc` -> `Rc` without pointer atomics. | imc/imac/imafc build OK; 59 host tests (re-run result below). |
| fuse-proto | **finding F1** (below), `build_request` sum overflow-checked. | emulator test failed before, passes after; host regression test added. |
| touch-proto | **finding F2** (below). | emulator test failed before; host test added. |
| wifi-fullmac | **finding F3** (below). | host test failed before; passes after. |

## 4. Findings in untrusted-input code (test first, then fix)

* **F1 fuse-proto `parse_dirents` (32-bit only, remote panic).** `let rec = (24 + nl + 7) & !7` ran *before* `nl > MAX_NAME`; `nl` is a u32 from the FUSE server's reply. On a 32-bit `usize` any `nl >= 0xFFFF_FFE9` overflows, and with `overflow-checks = true` (the kernel profile) that is a kernel panic triggered by a hostile server; on 64-bit it is harmless. Reproduced on the emulator (`fuse_dirent_namelen_u32max`: "attempt to add with overflow", `lib.rs:290`), fixed by checking `nl` first. Also `build_request` summed argument lengths unchecked (`try_fold` + `checked_add` now). Host test `dirent_namelen_near_u32max_is_invalid` added (passes on 64-bit before and after: it cannot fail on this host).
* **F2 touch-proto `Affine::apply` / `from_3points` (all architectures).** Calibration with extreme coefficients overflowed i128 (`apply`, `2 * n + d`) or i64 (`from_3points`, products of coordinates >= 2^31) and panicked under overflow checks. Source of the numbers: the calibration string `Affine::parse` accepts. Fixed with saturating i128 arithmetic in `apply` and i128 intermediates + `try_from` (None when the result does not fit) in `from_3points`. Host test `affine_extreme_coefficients_do_not_overflow` fails before, passes after.
* **F3 wifi-fullmac `Wifi::ioctl` (all architectures).** `control_frame` writes `v.len() as u16` and `len as u32`; a payload over 65 535 bytes produced a frame with a truncated length. Now refused with `Error::Invalid` when the frame would exceed `MAX_FRAME`. Test `ioctl_oversize_payload_is_refused_not_truncated` failed before, passes after. Not remote-reachable (the payload comes from the local caller).
* **Reviewed, no defect found** (32-bit semantics checked by reading plus the emulator sweeps): ntfs-ro (u64 sizes all go through `try_into`/caps; `comp_shift <= 16`, units <= 1 MiB), squashfs-ro (`frag_off < block_size` is enforced in `inode()` before the `frag_off as usize + inb` sum; hand-built image test `squashfs_frag_off_u32max_refused`), bt-hci (all wire lengths are u8/u16), nmea, emmc-proto, sd-proto, ir-decode (durations up to `u32::MAX` at every position of every protocol frame), netlimit (time near `u64::MAX`).
* **Reported, not changed:** `touch_proto::Affine::apply` uses `i128` on every touch event (software `__multi3`/`__divti3` on RV32, a few hundred cycles; fine at touch rates, avoid in a hot loop). pomelofs, tpm2: only compile-checked for 32-bit; its `as usize` sites (alloc_map 17, fs 18, crc32c 10, disk 7, tree 8) were not reviewed one by one and no emulated test exists for them. ntfs-ro and squashfs-ro have no 32-bit execution test on a *valid* big image (only the hand-built tiny one above and decompressor fuzz).

## 5. Stack

Measured on the emulator (bytes below the harness baseline; lower bounds because the fuzz inputs mostly fail early) and the largest single frames from `tools/stack-frames.sh` (riscv32imc, opt-level 2):

| crate | measured worst | largest frames (bytes) |
|---|---|---|
| fuse-proto | 96 | parse_attr_out 224, parse_entry 208, parse_dirents 128 |
| bt-hci | 160 (H4 reassembler) | Event::parse 96, Reassembler::push 80 |
| nmea | 896 | parse 384, Receiver::feed/render 160 |
| ir-decode | 848 (Decoder owns a 140 x u32 = 560-byte buffer; put it in a static on small stacks) | Decoder::feed 112 |
| emmc-proto | 528 | init/read_ext_csd 512-560 (EXT_CSD is a 512-byte stack array) |
| sd-proto | 0 | 16 |
| touch-proto | 96 | Tracker/transform up to 464, Goodix probe 304 |
| wifi-fullmac | 96 | do_escan (mock) 176, escan::parse_result 144 |
| squashfs-ro | 13 920 (random-input decompressor sweep) | inflate Huff::new 2032, zstd read_tree 736 |
| pomelofs | not measured | hmac 592, SubRec::decode 496, sort 448, sha256 compress 304 |
| ntfs-ro | not measured | lznt1 128, decode_runs 96 (heap `vec![0;..]` for records/clusters) |

Worst case for the parsers an ESP32 would use (nmea, ir-decode, bt-hci, touch-proto): under 1.5 KB including call chains, so the default 8 KB ESP-IDF-style main stack is ample. emmc-proto needs about 1.2 KB (`init` 512 + `read_ext_csd` 560, they nest). Frame sizes are per function and only for non-generic code; generic code (wifi `Wifi<S>`, ntfs `Volume<R>`, i2c) is instantiated in the user crate.

## 6. Footprint (riscv32imc, release)

Method 1, "obj": `cargo rustc --release --lib --target riscv32imc... -- --emit=obj -C codegen-units=1`, one object per crate, GNU `size` (text = code + rodata = flash; data + bss = RAM). Upper bound: includes every non-generic function, before `--gc-sections`; generic code is missing. Method 2, "bin": `rv32/footprint` links a tiny binary per crate instantiated with the crate's own mocks (opt-level s, LTO, overflow checks ON), flash = `.text + .rodata`.

| crate | obj o2 (overflow checks ON) flash | obj os flash | static RAM | linked bin flash |
|---|---|---|---|---|
| nmea | 14 121 | 12 714 | 0 | |
| ir-decode | 7 810 | 6 531 | 0 (+560 B per `Decoder`) | |
| bt-hci | 11 307 | 9 839 | 0 | |
| touch-proto | 33 467 (includes the scripted mocks) | 31 661 | 0 | |
| i2c-core | 42 (generic) | 126 | 0 | 480 (smbus_xfer) |
| netlimit | 2 428 | 2 194 | 0 | |
| cred-core | 890 | 834 | 2 048 (`Table`: 64 rows x 8 x u32) | 430 + 2 048 RAM |
| emmc-proto | 22 731 (includes mock) | 23 815 | 0 | |
| sd-proto | 2 589 | 3 197 | 0 | |
| fuse-proto | 5 047 | 4 583 | 0 | |
| wifi-fullmac | 31 571 | 26 958 | 0 | 41 376 (with MockChip) |
| ntfs-ro | 6 334 | 7 259 | 0 | 38 650 |
| squashfs-ro | 28 114 | 23 358 | 0 | 33 664 |
| pomelofs | 52 338 | 48 698 | 19 | |
| tpm2 | 1 756 | 1 608 | 0 | |

Heap is separate: nmea/ir-decode/bt-hci/touch use KBs; wifi-fullmac's mock chip uses 800 KB (mock only, not the driver); ntfs-ro allocates 64 KiB scratch per `statfs`; squashfs-ro decompressors allocate up to a block (1 MiB max).

## 7. Not tested / limits

* No real RISC-V hardware, no qemu: the emulator is home-made (RV32IMC only, no CSR semantics, no atomics, no float). It was validated only by running these tests (and the panic reproductions), not against a reference. The `riscv32imac`/`imafc` targets were compile-checked only, never executed.
* The interrupt-masking fallback was never executed with real interrupts.
* `cargo test` was not run under a 32-bit host target (none installed, offline).
