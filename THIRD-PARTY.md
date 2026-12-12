# Third-party code in the Pomelo source tree

The Pomelo kernel is GPL-2.0-only (see `LICENSE`). The kernel build uses the Rust crates below, vendored under `vendor/`
(the build is offline, see `.cargo/config.toml`). All of them are permissively licensed and compatible with GPL-2.0-only.

Licences were read from each vendored crate's `Cargo.toml` and licence files. The set that is linked into the x86_64
kernel was taken from `cargo tree --offline --target x86_64-unknown-none` in `pomelo/` (2026-12-12).

## Linked into the kernel (x86_64)

| Crate | Version | Licence | Used for |
|---|---|---|---|
| smoltcp | 0.11.0 | 0BSD | TCP/IP stack (IPv4, IPv6, ARP, ICMP, UDP, TCP, DHCP) |
| managed | 0.8.0 | 0BSD | smoltcp dependency |
| heapless | 0.8.0 | MIT OR Apache-2.0 | smoltcp dependency (fixed-capacity collections) |
| hash32 | 0.3.1 | MIT OR Apache-2.0 | heapless dependency |
| byteorder | 1.5.0 | Unlicense OR MIT | heapless/smoltcp dependency |
| bitflags | 1.3.2 | MIT OR Apache-2.0 | smoltcp dependency |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | dependency of the above |
| stable_deref_trait | 1.2.1 | MIT OR Apache-2.0 | heapless dependency |

## Vendored but not linked into the x86_64 kernel

These appear in `pomelo/Cargo.lock` as optional dependencies (the `defmt` and `thiserror` features of other crates) or
as build-time macros. They are not compiled into the default kernel image.

| Crate | Version | Licence |
|---|---|---|
| defmt, defmt-macros, defmt-parser | 0.3.101 and 1.2.0 / 1.2.0 / 1.1.0 | MIT OR Apache-2.0 |
| thiserror, thiserror-impl | 2.0.21 | MIT OR Apache-2.0 |
| proc-macro2, quote | 1.0.107 / 1.0.47 | MIT OR Apache-2.0 |
| syn | 3.0.10 | MIT OR Apache-2.0 |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |

The licence texts are in each crate's directory under `vendor/`.

## Other ports and tools

`pomelo/arm64`, `rv32`, `rv64` and `flash` are separate crates; `rv64` and `flash` have no external dependencies. The
dependency sets of `arm64` and `rv32` were **not** re-checked for this file. Userland packages of the distribution images
(Ubuntu packages, fonts, CA certificates, llama.cpp, etc.) carry their own licences and are listed with the image
build scripts, not here. `nt-user/` (MIT) and `arm64-win/` are kept out of this repository.
