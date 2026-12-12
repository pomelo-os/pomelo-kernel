# Pomelo arm32: phase 0, boot of the Raspberry Pi 1 class (ARMv6)

Status of 2026-12-12.  Source: `pomelo/arm32/` (about 450 lines, no dependencies).  Build: `./build-arm32.sh`; test: `./run-arm32-tests.sh`.

**Scope, honestly:** this is a boot test, not an operating system.  It starts on the BCM2835 (Raspberry Pi 1, A/B/A+/B+, Zero, CM1: ARM1176JZF-S,
ARMv6, one core), prints on the serial port and on HDMI (firmware frame buffer), talks to the firmware, uses the timer, handles two kinds of exceptions and runs with the MMU and
the caches on, then halts with the output on the screen.  There are no processes, no user mode, no heap, no interrupts, no file system, no Linux system-call ABI.  Pomelo for this board
(as opposed to this boot test) would be a new port of the size of `pomelo/arm64` (about 16,000 lines) or `pomelo/rv32` (about 5,000).
Pi 2 (v1.1, ARMv7) and the 32-bit-only models are not covered either; the Pi 2 v1.2, Pi 3 and later have 64-bit cores and run the arm64 port.

## What runs (QEMU `raspi1ap` = Raspberry Pi A+, BCM2835, 448 MiB ARM memory reported by the firmware emulation)

| Check | What it shows |
|---|---|
| CPU is an ARM1176 (MIDR part 0xb76), supervisor mode, interrupts masked | the entry state the firmware gives |
| mailbox property calls: UART clock, board revision, ARM memory | firmware interface, as on silicon |
| 1 MHz system timer measures a 10 ms wait | peripheral access |
| undefined instruction: handler runs, execution continues after it | vectors copied to address 0, banked stacks |
| MMU + D-cache + I-cache + branch prediction on (SCTLR) | ARMv6 section table (XP=1), identity map of RAM, device mapping of the 16 MiB of peripherals |
| aliased section: write at 0xc0000000 reads back at physical 0x200000 | virtual != physical mapping works |
| data abort on an unmapped address: DFAR = address, DFSR = section translation fault (5), execution continues | abort handling |
| frame buffer (HDMI text console): a glyph drawn with the MMU on reads back with the right number of lit pixels | the frame buffer lives in GPU memory, mapped as device memory |
| a 2,000,000-iteration loop with the caches on gives the exact sum computed on the host | code runs right with caches and prediction on |

`./run-arm32-tests.sh`: the flat `kernel.img` (loaded at 0x8000 with `-device loader`, the way the Pi firmware loads it) and the ELF, 3 runs each, all
11 checks, `ARM32 BOOT OK`; the kernel then halts on purpose (so the script stops QEMU).  Result: 6 of 6 pass.  A QEMU screen dump of the frame buffer shows the same text as the serial port (640x480, all lines readable).

## What was found on the way
* QEMU loads a raw ARM32 image given with `-kernel` at 0x10000, not at 0x8000 where the Pi firmware loads `kernel.img`: the first boot printed nothing.  The
  test uses `-device loader,addr=0x8000` for the flat image.
* lld adds a read-only segment for the ELF headers at address 0 unless the linker script has an explicit `PHDRS`; the flat-image maker refuses an image
  that does not start at 0x8000.
* My own bug: the vector copy used the word index as an address; it corrupted the first bytes of memory and the machine restarted in a loop.
* The repository's cargo config replaces crates.io by `vendor/`, which lacks what `-Z build-std` needs for `core`: `build-arm32.sh` copies the crate to a
  temporary directory and builds there with the host's registry cache (the same trick as the UEFI loader).

## First report from a board (2026-12-12)
A Pi 1 with the first HDMI version showed the firmware's rainbow splash (so the card, `config.txt` and the firmware work) and a yellow lightning bolt (under-voltage warning: the
power supply gave less than about 4.63 V), and no text.  Not known: whether the kernel ran at all.  Suspect: the mailbox buffer was given to the VideoCore as a plain physical
address (the cached alias 0x0); the documented address for the BCM2835 property mailbox is the uncached alias 0xc0000000.  QEMU accepts every alias, so the tests could not tell.
Change: the three aliases are tried in turn (the answered one is remembered and printed), and the activity LED shows progress codes (1 = kernel running, 2/6 = mailbox
answered / not, 3/5 = frame buffer / none, then a slow or a fast blink) so that the next report needs neither a serial adapter nor a picture.  Whether this fixes it is not known.

## NOT verified (read before putting it on a board)
* **Never run on silicon.**  Everything above is QEMU TCG: QEMU does not model the caches, cache maintenance, the real timing of the GPIO pull sequence,
  the UART baud divisor, or the VideoCore.  Register offsets and sequences are from the BCM2835 peripherals manual and ARM1176 TRM from memory.
* The serial port: GPIO14/15 ALT0, PL011 at 115200 8N1 with the UART clock set to 4 MHz through the mailbox (divisors 2 and 11); if the firmware does not
  answer, 48 MHz (26 and 3) is used.  On a real board the baud rate could be wrong if the mailbox answers but the clock is not what was asked.
* The HDMI console: QEMU's frame buffer emulation accepted the request and showed the text; the real firmware may give another pitch, another pixel order (white on
  black is the same in every order, colours were not used), or refuse 640x480 for the connected monitor.  The frame buffer address is taken as `bus address & 0x3fffffff`
  and mapped as device memory; that is the documented VideoCore alias, not tested on silicon.  The text wraps at 80 columns; the screen is cleared when it is full.
* Cache coherency with the VideoCore: after the caches are on, the code does not use the mailbox again; a real driver would need cache maintenance.
* The ATAG path (memory size from the boot tags) was not exercised: QEMU passes none for `-device loader` and `-kernel` ELF, so that check passes vacuously
  ("when there is one").  The device-tree path only prints the size.
* The Pi 1 B+ / Zero / CM1 differ from the A+ in board-level wiring only, not in the SoC: not tried.

## Putting it on an SD card (untried on a board)
`./make-pi1-package.sh FWDIR` builds `out/arm32/pomelo-arm32-pi1-sd.zip`: a 128 MiB MBR + FAT32 disk image, the same files for copying onto a card,
SHA256SUMS and a README for writing it from a Mac (`docs/ARM32-PI1-SD.md`).  FWDIR holds Broadcom's `bootcode.bin start.elf fixup.dat LICENCE.broadcom`
(raspberrypi/firmware tag 1.20260915, sha256-pinned in `pomelo/tools/arm64-pi-firmware.sha256`; not in the repository, and the zip is not committed).
Checked: the zip unpacks, SHA256SUMS match, the image has one bootable FAT32 (LBA) partition at sector 2048, `fsck.fat` finds no error, and `kernel.img` read back
from the image is byte-identical to the build.  The first version had no HDMI output and a blank screen told nothing (reported by the first person to write it to a card); the text console on HDMI and the firmware's rainbow splash were added for that reason.  A serial adapter (3.3 V) on GPIO14/15 is optional now.
`make-pi-image.sh` is for the arm64 images and was not adapted.

## Next steps, if this goes on
1. Try it on the board and report what the serial port shows (or does not).
2. Interrupts: the BCM2835 interrupt controller and the system timer match, then a tick.
3. Page allocator and a heap (the arm64 `mm` code is the model), 4 KiB pages with permissions (W^X) instead of sections.
4. User mode, system calls (EABI), a first process: the start of a real port.
