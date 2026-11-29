# AMD-Vi (AMD IOMMU) driver for Pomelo - delivery notes

Tree: <workspace>/work-amdvi (baseline: <workspace>/baseline-pre-hw13).
Patch: delivery.patch (generated at the end).

## PROGRESS (updated as items finish)

- [x] 1. iommu dispatcher (VT-d code moved verbatim to src/drivers/vtd.rs; src/drivers/iommu.rs dispatches by DMAR vs IVRS; iommu=off, intel_iommu=off, amd_iommu=off|debug)
- [x] 2. AMD-Vi basics (src/drivers/amdvi.rs, amdvi_ivrs.rs, acpi.rs hook): IVRS parse, MMIO, 2 MiB device table all blocked, cmd ring + completion-wait with time-out, event log polled, takeover of firmware-enabled unit
- [x] 3. v1 4-level page tables, kernel domain 1:1, private domains, INVALIDATE_* commands, aliases (IVRS + PCI bridges), unity ranges
- [x] 4. QEMU tests: tools/amdvi-test.py, `make test-amdvi` (boot, block devs, bridge alias, options, withhold via HDA, drvhost iso/dma/net/ko/msi/crash): PASS on TCG and on KVM. QEMU 8.2 limitation: no IO_PAGE_FAULT events ever reach the event log, so fault counters are untested (see docs/iommu.md). Regression suites: running sequentially (log /tmp/claude-1000/regress.summary), results below when done
- [x] 5. Diagnostics /proc/iommu, boot block, amd_iommu=debug done; defensive paths written (untested on real HW)
- [x] 6. docs/iommu.md + README

## Notes / findings

- QEMU 8.2 amd-iommu: blocked DTE (V=1,TV=0) silently blocks without event; PR=0 PTE with next-level 0 is a silent leaf (so tables use next-level hints in not-present entries); event tail register is not exposed (scan-mode workaround in amdvi.rs); events still not observed in ring (debugging).

## Regression results (sequential, one QEMU at a time, host load ~50-60)

Run in this tree (summary of `make` targets): PASS: test-disk, test-usb, test-usb2, test-gpu, test-wayland, test-sysfs, test-ps2,
test-nic (failed once under load on the rtl8139 flood step, passed on rerun), test-nic2, test-nic3, test-sd, test-raid, test-audio, test-misc,
test-acpi, test-parts, test-drvhost (default Intel, all scenarios), test-wifi, test-pfs, test-install, test-amdvi (TCG and KVM; also drvhost on amd-iommu).

Failures that are NOT caused by this work (reproduced on an unmodified build of the baseline, built in a scratch copy, since removed):
* `make test`: all `ct32_*` (32-bit PE) tests time out after 300 s (baseline `make test ONLY=ct32_hello`: same). The other 95 tests print `[ ok ]`. Because of this, `make test-uefi` case "full suite via UEFI" times out (10/11 other UEFI cases pass).
* `make test-fs2`: btrfs fuzz "IMAGE GREW to ... bytes" (baseline: same).
* `make test-desktop`: fails in desktop-debs packaging (`build/desktop/out/.../libpomelo.so.0` missing in this private tree; needs the desktop build artifacts); not run further.
The final `make test` was not completed to the end (it only waits out ct32 timeouts); partial log shows no failure other than ct32_*.

## What was NOT verified (real hardware / emulation gaps)
* Real AMD hardware: nothing. Ask the user to paste back: the boot log block (`iommu: IVRS: ...` and `iommu: AMD-Vi DMA remapping on ...` or the single failure line), `cat /proc/iommu`, `lspci -nn`; if the screen or a device breaks, boot with `amd_iommu=off`.
* QEMU 8.2 amd-iommu never writes events to the event log (tried: 32/64-bit head/tail writes, event interrupt enable, scanning the ring memory), and silently blocks V=1/TV=0 entries: IO_PAGE_FAULT decoding, fault counters and the "iommu: blocked DMA" log line are untested; blocking is shown by effect.
  drvhost-test.py runs with `DRVHOST_IOMMU=amd` skip only the counter assertions (`drvhost.nofaults=1` for t_drvhost).
* Interrupt remapping is off (as in the VT-d backend): MSI messages pass.

## Files
New: src/drivers/{vtd,amdvi,amdvi_ivrs}.rs, user/t_iommu.c, tools/amdvi-test.py, docs/iommu.md. Changed: src/drivers/{iommu,mod}.rs (dispatcher), src/arch/acpi.rs (IVRS hook),
src/main.rs + src/fs/procfs.rs (option parsing, /proc/iommu), Makefile (test-amdvi, t_iommu), tools/drvhost-test.py (DRVHOST_IOMMU=amd), tools/audio-test.py (AUDIO_IOMMU), user/t_drvhost.c, README.md.
