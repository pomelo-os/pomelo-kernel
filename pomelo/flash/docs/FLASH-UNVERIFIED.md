# pomelo-flash: what is and is not verified

Everything below was tested on a Linux x86_64 host with files, pseudo-terminals and a local browser client. No SD card
reader, no USB disk and no ESP board was attached.

## SD card / USB writer
Verified: safety checks (non-removable, mounted partitions by name, image larger than target, wrong confirmation, not a
block device), write + read-back SHA-256, `verify` MATCH/MISMATCH, refusal of a corrupt compressed image before the
target is touched (the target file's hash is unchanged), refusal of an oversize compressed image.
Not verified: a real removable device. The "removable" and "partition mounted" checks read /sys/block and /proc/mounts
and were only unit-tested on strings plus a dry run against this machine's fixed disk (refused as non-removable).
Known gaps: no Windows or macOS build; sector-size and USB card readers that report removable=0 need --allow-fixed;
`posix_fadvise(DONTNEED)` is a hint, so a read-back may still be served from a controller cache.

## gzip / xz readers (no dependencies)
Verified against files produced by the real `gzip` (levels 1, 6, 9; concatenated members; empty) and `xz` (levels 0, 1, 3,
6, 9, 9e; crc32, crc64, sha256 and no check; multi-block; lc/lp/pb variations; concatenated streams; empty): 22/22 outputs
byte-identical, corruption at four positions and truncation rejected (tests-xz.sh). A bug found on the way: the index
check initially compared the wrong block size; fixed. Not supported: BCJ/delta filters, dictionaries over 1 GiB.
Speed (this machine): gzip about 160 MB/s; xz was not timed separately.

## ESP serial flasher (esp.rs, serial.rs)
Written from memory of the ROM bootloader protocol as used by esptool (SLIP framing, commands SYNC 0x08, SPI_ATTACH 0x0D,
SPI_SET_PARAMS 0x0B, FLASH_BEGIN 0x02 with the extra encryption word, FLASH_DATA 0x03 with the 0xEF-seeded XOR checksum,
FLASH_END 0x04, CHANGE_BAUDRATE 0x0F, SPI_FLASH_MD5 0x13, 2 status bytes).
Tested only against two simulated ROMs written by the same author from the same description (a Rust one in the unit tests
and a Python one on a pty): they prove the framing, sequence numbers, checksums, erase/write and MD5 verification logic are
self-consistent and that a flipped bit is caught. They cannot show that a real ESP32-P4 accepts the commands.
Things most likely to differ on a real chip: status-byte length, the FLASH_BEGIN payload for the P4, the MD5 response
format, timeouts for erasing, the DTR/RTS reset sequences (classic and USB-Serial-JTAG, unverified), and the baud rates
(CHANGE_BAUDRATE with 0 as the old rate). Uncompressed writes only (no deflate), so large images are slow.
First use on a real board: use a spare board and start at 115200 with --reset none, putting the board in download mode by hand.

## Browser interface
Verified with curl: token required, wrong token / foreign Host header / POST without a JSON content type refused,
wrong confirmation fails the job without writing, a complete write job finishes and the target is identical.
Not verified: the page itself in a real browser (no browser was driven; the JavaScript was not executed by anyone), long
jobs, two browsers at once. It listens on 127.0.0.1 only; writing devices needs the permissions of the user running it.
