# Pomelo NOR flash crates

Workspace: `nor-core` (trait, Region, CRC-32, MD5), `spi-nor` (driver), `nor-sim` (simulator + fault injection),
`nor-part` (ESP partition table, OTA), `nor-log` (KV store + files), `nor-tests` (all tests), `glue/` (arm64 source).
Run `cargo test --offline`.  Read `docs/NOR-ASSUMPTIONS.md` before trusting anything, `docs/NOR-INTEGRATION.md` to use it.
