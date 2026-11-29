# Pomelo build: user programs (host gcc) -> rootfs -> initramfs.cpio -> kernel (cargo) -> QEMU.
CARGO     ?= $(HOME)/.cargo/bin/cargo
PYTHON    ?= python3
KERNEL    := target/x86_64-unknown-none/release/pomelo
U         := build/user
ROOTFS    := build/rootfs
CPIO      := build/initramfs.cpio
# 384 MiB: with the hypervisor code and t_kvm in the image the 256 MiB test guest had under 1 MiB of headroom and the
# OOM killer ("Killed", rc 137) hit the heavy Windows/Python tests late in the suite, in some runs only.
MEM       ?= 384M
# tools/dotnet/stage (Mono + CoreCLR, docs/DOTNET.md) makes the initramfs ~130 MB bigger: more RAM then (an explicit MEM= still wins)
ifneq ($(wildcard tools/dotnet/stage/.stamp),)
ifeq ($(origin MEM),file)
MEM := 1024M
endif
endif
# the two PuTTY installers (docs/PUTTYMSI.md, 7 MB in the initramfs plus their extraction) tip the 256 MiB test guest into the OOM killer late in the suite
ifneq ($(wildcard tools/apps/dl/putty-msi/putty-64bit-0.85-installer.msi),)
ifeq ($(MEM),256M)
MEM := 384M
endif
endif
# SMP=N gives the guest N processors (make test SMP=4); the kernel starts them all (docs/SMP.md).
SMP       ?= 1
QEMUFLAGS := -machine q35 -cpu max -smp $(SMP) -m $(MEM) -nodefaults -display none -serial stdio \
             -no-reboot -device isa-debug-exit,iobase=0xf4,iosize=0x04

# QEMU_EXTRA=...: more QEMU arguments (development: e.g. -append strace=2)
QEMUFLAGS += $(QEMU_EXTRA)

# DISK=<image>: attach a raw disk image as a read-only virtio-blk device. The kernel
# mounts an ext2 file system found on it over / (see src/drivers, src/fs/ext2.rs).
DISK      ?=
ifneq ($(DISK),)
QEMUFLAGS += -drive file=$(DISK),format=raw,if=none,id=d0,readonly=on -device virtio-blk-pci,drive=d0
endif

# Shell of the rescue initramfs (MODE=boot) and the debs the installer unpacks.
POMELO_SH ?= build/debroot/usr/bin/pomelo-sh
# Sibling directories (prebuilt debs, caches, the Linux reference tree) are looked up next to this tree.
KROOT     := $(abspath ..)
DEBS      ?= $(KROOT)/pomelo-os-debs

# MODE=test: /init runs the test suite.  MODE=shell: /init respawns /bin/sh (see `make shell`).
MODE      ?= test
# BUSYBOX=0 builds a rootfs without busybox (the shell tests are then skipped by init).
BUSYBOX   ?= 1
# INITRAMFS=slim: the embedded initramfs of a desktop-image kernel (docs/BOOT.md): no test programs, the Windows layer and
# other non-early files go to build/payload (installed into the disk image by the image scripts) instead of the kernel.
# The default (full) is what `make test` needs.
INITRAMFS ?= full

LIBC_CFLAGS := -std=gnu11 -O2 -Wall -Wextra -static
RAW_CFLAGS  := -O2 -Wall -Wextra -static -nostdlib -ffreestanding -fno-pie -no-pie \
               -fno-stack-protector -fcf-protection=none -Wl,--build-id=none

CRASHES := crash_null crash_kread crash_kwrite crash_kexec crash_nx crash_rotext crash_priv crash_ioport spin
TESTS   := t_disk t_fork t_exec t_pipe t_fs t_signal t_sigfault t_compat32 t_time t_stress t_mmap t_thread_static \
           t_browserk t_wxjit t_acct t_unix t_epoll t_pipemany t_pty t_times t_eventfd t_inotify t_proc t_smp t_smp_parallel t_smp_stress t_avx t_cred t_mount t_sysfs t_cpuinfo t_pm t_coldread t_futexlat t_rusage t_mlock t_prefetch t_pci t_acpi t_fat t_fs2 t_parts t_pfs t_lvm t_raid t_net t_netcmd t_netctl bench_net t_net6 t_mkfs t_ext4 t_bench t_cmds fbdemo t_input t_ps2 t_evprobe t_modetest t_gfx t_fcntl_lock t_ident t_nice t_prio_bench t_suid t_aisec t_caps

# alsa-lib from the host (optional): t_alsa dlopen()s it to test /dev/snd with real ALSA code.
ALSA_LIB := $(wildcard /usr/lib/x86_64-linux-gnu/libasound.so.2)
ALSA_CONF := /usr/share/alsa

# Dynamically linked programs: need ld.so + shared libraries in the rootfs.
DYN_CFLAGS := -std=gnu11 -O2 -Wall -Wextra
# libdrm headers and tools from the Ubuntu archive (unpacked without root, see tools/fetch-drm.sh):
# t_drm and the unmodified `modetest` need them; without them the DRM tests are skipped.
DRM_ROOT   := $(CURDIR)/build/debs/root
$(shell $(CURDIR)/tools/fetch-drm.sh)
DRM_OK     := $(and $(wildcard $(DRM_ROOT)/usr/include/xf86drm.h),$(wildcard /usr/lib/x86_64-linux-gnu/libdrm.so.2),$(wildcard $(DRM_ROOT)/usr/bin/modetest))
DRM_TESTS  := $(if $(DRM_OK),t_drm t_sync modetest proptest vbltest probe)
DYN_TESTS  := $(DRM_TESTS) t_atomic t_pty_dyn hello_dyn hello_dyn_nopie t_dl t_thread t_stress_threads t_wayland_ipc $(if $(ALSA_LIB),t_alsa)
# An unmodified distro binary, installed as /bin/host_<name>, to prove that
# programs not built by us run too. Must not need libraries beyond DYN_LIBS.
HOST_BIN   ?= /usr/bin/cat
HOST_PROG  := host_$(notdir $(HOST_BIN))
# /dev/kvm test (docs/virtualization.md); dynamically linked to keep the 256 MiB test image small.
DYN_TESTS  += t_kvm
DYN_PROGS  := $(DYN_TESTS) $(HOST_PROG)
# Everything that may be staged under /lib/x86_64-linux-gnu. tools/mklibs.py runs
# ldd on each DYN_PROGS binary and fails the build if one needs anything else.
DYN_LIBS   := libc.so.6 libm.so.6 libgcc_s.so.1 libatomic.so.1 $(if $(ALSA_LIB),libasound.so.2) $(if $(DRM_OK),libdrm.so.2)
# Loaded at run time, invisible to ldd: libm by t_dl's dlopen(), libgcc_s by glibc
# itself (pthread_exit/pthread_cancel unwind through it; without it glibc aborts
# with "libgcc_s.so.1 must be installed for pthread_exit to work").
DYN_DLOPEN := libm.so.6 libgcc_s.so.1 $(if $(ALSA_LIB),libasound.so.2)

# Graphics: DRM/KMS (virtio-gpu, bochs-display, generic framebuffer) and evdev input.
# tools/gpu-test.py boots QEMU with each GPU in turn, takes screendumps at the
# guest's request and checks the pixels; input is injected through the monitor.
test-gpu: kernel
	-@$(MAKE) --no-print-directory build/gfx.img
	python3 tools/gpu-test.py

# The graphics userland disk (Mesa llvmpipe, kmscube, Weston): host libraries + Ubuntu debs, no root.
.PHONY: gfx-disk test-wayland
build/gfx.img: tools/build-gfx-disk.sh tools/mkgfxdisk.py tools/fetch-gfx.sh $(wildcard tools/gfx/*)
	sh tools/build-gfx-disk.sh
gfx-disk: build/gfx.img

# A real Wayland compositor (Weston, DRM backend) on three GPUs with client windows and input injection,
# plus Mesa software GL (EGL/GBM, kmscube).
test-wayland: kernel build/gfx.img
	python3 tools/gpu-test.py wayland wayland-bochs wayland-vmware mesa-info mesa-kmscube

# TPM behind the ACPI TPM2 table over TIS and CRB (swtpm), /dev/tpm0, ACPI start method, PomeloFS sealing.
.PHONY: test-tpm2
test-tpm2: kernel
	python3 tools/tpm2-test.py

# ACPI: AML interpreter (host unit tests + fuzz), power-off/reset, buttons, battery, thermal (QEMU, synthetic table).
.PHONY: test-acpi
test-acpi: kernel
	cd tools/acpi-host && . $(HOME)/.cargo/env && cargo test --offline --release 2>&1 | grep -E "^test |test result"
	python3 tools/acpi-test.py

# Power management: host decoder tests (C-states, P-states, fuzz) and the QEMU suite (docs/power-management.md).
.PHONY: test-pm
test-pm: bios-test-image
	cd tools/pm-host && . $(HOME)/.cargo/env && cargo test --offline --release --target x86_64-unknown-linux-gnu 2>&1 | grep -E "^test |test result"
	python3 tools/pm-test.py

# /sys, uevents and the udev database against known QEMU devices (hot-plug through the monitor).
.PHONY: test-cpuinfo
# CPU identification, topology and NUMA under QEMU topologies (-smp / -numa), plus the host-side decoder checks.
test-cpuinfo: kernel
	python3 tools/cpuinfo-host-check.py
	cd tools/cpuinfo-host && . $(HOME)/.cargo/env && cargo test --offline --release --target x86_64-unknown-linux-gnu 2>&1 | grep -E "^test |test result"
	python3 tools/cpuinfo-test.py

.PHONY: test-sysfs
test-sysfs: kernel
	python3 tools/sysfs-test.py

# Sound (needs an audio device: run by `make test-audio`, not by init).
TESTS   += t_audio t_rtc t_i2c t_gpio t_spi t_iommu t_tpm
TESTS   += t_usb t_usb2 t_bt t_nicflood t_flood

PROGS   := pomelo-udevd pomelo-tlsd hello_raw hello_libc hello_pie mem sec_abi $(CRASHES) $(TESTS) $(DYN_PROGS) pe_load hello.exe ntdll.dll kernel32.dll hello2.exe hello2_hi.exe hello3.exe hello4.exe user32.dll gdi32.dll hello5.exe hello6.exe hello7.exe hello8.exe hello9.exe hello11.exe hello12.exe hello13.exe hello14.exe hello16.exe ntapi1.exe ntapi2.exe opengl32.dll dxgi.dll d3d11.dll d3d9.dll msvcrt.dll advapi32.dll version.dll comctl32.dll riched20.dll msftedit.dll uxtheme.dll dwmapi.dll ole32.dll combase.dll shell32.dll ws2_32.dll shlwapi.dll bcrypt.dll bcryptprimitives.dll msi.dll comdlg32.dll oleaut32.dll imm32.dll gdiplus.dll dwrite.dll winsys.dll winmm.dll pomelo-audiod dinput8.dll xinput1_4.dll xinput1_3.dll xinput9_1_0.dll bench_c bench_init bench.exe fwddll.dll lazydll.dll usefwd.dll cyc1.dll cyc2.dll tlsdll.dll testdll.dll chaindll.dll faildll.dll baddll.dll
PROGS   += kernelbase.dll # docs/KERNELBASE.md
# Needs a UEFI boot (tools/uefi-test.py); not run by init.
PROGS   += t_firmware hwreport
# User-space driver host: unmodified Linux e1000 driver + shim (see docs/driver-host.md).
DRVHOST_PROGS := e1000_host drvhost t_drvhost t_genl t_apd t_sniff t_wifixfer wifihost drvhost-diag t_wifibridge wifihost-iwl
PROGS   += $(DRVHOST_PROGS)
# C programs built with MinGW-w64 (tools/mingw: see docs/NT-BRANCH.md) run against our msvcrt.dll.
MINGW_GCC := tools/mingw/root/usr/bin/x86_64-w64-mingw32-gcc-win32
ifneq ($(wildcard $(MINGW_GCC)),)
CT_EXES := $(patsubst nt-user/c-tests/%.c,%.exe,$(wildcard nt-user/c-tests/ct_*.c)) ct_cxx.exe ct_ustdio.exe comsrv.dll regsvr32.exe
PROGS   += $(CT_EXES) gdi2demo.exe
PROGS   += usp10.dll # games-load (docs/GAMES-LOAD.md)
ifneq ($(wildcard tools/nsis/root/usr/bin/makensis),)
PROGS   += pomelo-setup.exe
INIT_DEFS += -DHAVE_NSIS
endif
# Windows Installer: msiexec.exe (C, links msi.dll) and test packages built on the host with wixl (tools/msitools,
# the Ubuntu msitools/wixl .debs unpacked: see docs/MSI.md); a large third-party package is used when present
PROGS   += msiexec.exe msiui.dll ct_msi.exe sc.exe svcd.exe msiscript.exe
ifneq ($(wildcard tools/msitools/root/usr/bin/wixl),)
PROGS   += pomelo-test.msi pomelo-old.msi pomelo-fail.msi pomelo-dllca.msi pomelo-reg.msi pomelo-tx.mst pomelo-script.msi pomelo-svc.msi pomelo-patchbase.msi pomelo-patch.msp pomelo-deltapatch.msp ct_msi2.exe
INIT_DEFS += -DHAVE_MSI
ifneq ($(wildcard tools/msi/7z2409-x64.msi),)
PROGS   += 7z-test.msi
INIT_DEFS += -DHAVE_MSI7Z
endif
# the official PuTTY 0.85 installers (docs/PUTTYMSI.md); third-party downloads, never committed
ifneq ($(wildcard tools/apps/dl/putty-msi/putty-64bit-0.85-installer.msi),)
ifneq ($(wildcard tools/apps/dl/putty-msi/putty-0.85-installer.msi),)
PROGS   += putty64.msi putty32.msi
INIT_DEFS += -DHAVE_PUTTYMSI
endif
endif
endif
INIT_DEFS += -DHAVE_CTESTS
endif

# 32-bit (PE32, WoW64-style) programs, stage 2a (docs/WOW64.md): our i686 DLLs (installed as C:\Windows\SysWOW64\*.dll) and
# C programs built with MinGW-w64 i686 (tools/mingw/root: the i686 .debs unpacked next to the x86_64 ones).
MINGW32_GCC := tools/mingw/root/usr/bin/i686-w64-mingw32-gcc-win32
ifneq ($(wildcard $(MINGW32_GCC)),)
PROGS   += msica32.exe msi32.dll
endif
WOW_DLLS    := wow_ntdll.dll wow_kernel32.dll wow_msvcrt.dll wow_user32.dll wow_gdi32.dll wow_advapi32.dll wow_comctl32.dll wow_riched20.dll wow_msftedit.dll wow_shell32.dll wow_shlwapi.dll wow_version.dll wow_comdlg32.dll wow_opengl32.dll wow_dxgi.dll wow_d3d11.dll wow_ole32.dll wow_oleaut32.dll wow_netapi32.dll wow_mpr.dll wow_wtsapi32.dll wow_imm32.dll wow_gdiplus.dll wow_dwrite.dll wow_uxtheme.dll wow_shfolder.dll wow_shcore.dll wow_rstrtmgr.dll wow_ws2_32.dll wow_winmm.dll wow_winsys.dll wow_dwmapi.dll
WOW_DLLS    += wow_kernelbase.dll # docs/KERNELBASE.md
ifneq ($(wildcard $(MINGW32_GCC)),)
CT32_EXES   := ct32_hello.exe ct32_stdio.exe ct32_k32.exe ct32_text.exe ct32_reloc.exe ct32_dyn.exe ct32_seh.exe ct32_thr.exe ct32_dll2.dll ct32_dll.dll ct32_dllfail.dll ct32_gui.exe ct32_gdi.exe ct32_comdlg.exe ct32_controls2.exe ct32_registry.exe ct32_process.exe ct32_pipe.exe ct32_xproc.exe ct32_thrctl.exe ct32_wgl.exe ct32_d3d11.exe ct32_d3d11_tess.exe ct32_d3d11_ctx.exe ct32_d3d11_bc.exe ct32_dxgi12.exe ct32_msvcseh.exe ct32_inno.exe ct32_vm.exe ct32_gdi2.exe ct32_gdiplus.exe ct32_dwrite.exe ct32_winsock.exe ct32_winsock2.exe ct32_advapi.exe ct32_rt_crt.exe ct32_gameinput.exe ct32_dinput.exe ct32_tls.exe ct32_tls_inet.exe ct32_wininet.exe ct32_keys.exe ct32_shellfs.exe ct32_audio.exe ct32_cxx4.exe ct32_net1.exe
CT32_EXES   += ct32_kernelbase.exe ct32_apiext.exe # docs/KERNELBASE.md
ifneq ($(wildcard tools/mingw/root/usr/bin/i686-w64-mingw32-g++-win32),)
CT32_EXES   += ct32_cxx.exe
INIT_DEFS   += -DHAVE_WOW32_CXX
endif
PROGS       += $(CT32_EXES) ct32_tmppath.exe
INIT_DEFS   += -DHAVE_WOW32
endif

# Real programs built with MinGW (tools/passlist/build.sh): run in the tests against their native outputs.
PL64_EXES := $(notdir $(wildcard tools/passlist/build/*.exe))
PL32_EXES := $(notdir $(wildcard tools/passlist/build32/*.exe))
PL_EXES := $(strip $(PL64_EXES) $(PL32_EXES))
PROGS   += $(PL_EXES)
ifneq ($(PL32_EXES),)
INIT_DEFS += -DHAVE_PL32
endif
ifneq ($(PL_EXES),)
INIT_DEFS += -DHAVE_PASSLIST
endif

# Inno Setup (docs/INNO.md): real Inno-built installers and the compiler, gated by tools/inno (downloaded by tools/inno/fetch.sh, never committed)
ifneq ($(wildcard tools/inno/dl/innosetup-6.0.5.exe),)
INIT_DEFS += -DHAVE_INNO
INNO_FILES := 1
endif

# stage 4 (docs/WIN32.md): thread contexts, APCs, named pipes, cross-process DuplicateHandle, inheritance (the test needs the 32-bit compiler)
ifneq ($(wildcard $(MINGW32_GCC)),)
PROGS   += ct32_stage4.exe
endif

# PuTTY (32-bit) against a local OpenSSH server in the guest (docs/WIN32.md): needs the unpacked Pomelo packages (build/debroot, made by
# the installer targets), the host's ssh-keygen and puttygen (throw-away keys; tools/sshtest/fetch.sh) and the staged PuTTY programs (tools/apps/run)
ifneq ($(and $(wildcard build/debroot/usr/sbin/sshd),$(wildcard build/debroot/usr/lib/openssh/sshd-session),$(wildcard /usr/bin/ssh-keygen),$(wildcard tools/sshtest/dl/root/usr/bin/puttygen),$(or $(wildcard tools/apps/run/putty32/plink.exe),$(wildcard tools/apps/run/putty64/plink.exe))),)
SSHTEST := 1
endif

# games-dd (docs/GAMES-DD.md): the 32-bit d3d9.dll, ddraw.dll (64 + 32 bit) and the d3dcompiler_47.dll stub (64 + 32 bit) with their tests
PROGS    += ddraw.dll d3dcompiler_47.dll
WOW_DLLS += wow_d3d9.dll wow_ddraw.dll wow_d3dcompiler_47.dll
WOW_DLLS += wow_dinput8.dll wow_xinput1_4.dll wow_xinput1_3.dll wow_xinput9_1_0.dll
ifneq ($(wildcard $(MINGW32_GCC)),)
GDD_CT32 := ct32_d3d9.exe ct32_d3d9_msaa.exe ct32_d3d9_srgb.exe ct32_d3d9_instancing.exe ct32_d3d9_ex.exe ct32_d3d9_sm3.exe ct32_ddraw.exe ct32_d3dcompiler.exe
PROGS    += $(GDD_CT32)
endif
PROGS   += t_smpx
PROGS   += ai_init # PID 1 of the AI benchmark guests (tools/ai-bench.py, docs/ai-bench.md)
USER    := $(addprefix $(U)/,init $(PROGS) $(WOW_DLLS))

# busybox-static from the Ubuntu archive; unpacked without root.
BB_DIR     := build/busybox-deb
BB_BIN     := $(BB_DIR)/root/usr/bin/busybox
BB_STAMP   := build/busybox.stamp
BB_APPLETS := sh ls cat echo mkdir rmdir rm cp mv ln pwd wc grep head tail sort uname true false \
              sleep env test [ printf seq touch stat id kill expr sed tr cut uniq tee xargs find \
              du hexdump md5sum date basename dirname yes clear chmod readlink which ps tty stty setsid mount umount timeout

.PHONY: all kernel user rootfs initramfs run test test-disk test-nvme test-usb test-usb2 gui screenshot shell user-check clean FORCE
all: kernel

# Intel HD Audio + OSS /dev/dsp + ALSA: QEMU records the output to a wav file, tools/audio-test.py analyses it.
.PHONY: test-audio test-ac97 test-sb16 test-gpu test-misc test-i2cgpio
# libgpiod's unmodified tools for the GPIO test: downloaded (not installed) and unpacked into build/gpiod;
# the next rootfs build stages them under /gpiod.
.PHONY: gpiod-fetch
gpiod-fetch:
	rm -rf build/gpiod && mkdir -p build/gpiod/dl && cd build/gpiod/dl && apt-get download gpiod libgpiod2t64 \
	    && for f in *.deb; do dpkg -x $$f ../root; done
	rm -f build/rootfs.stamp

test-i2cgpio: kernel
	python3 tools/i2cgpio-test.py
test-misc: kernel
	python3 tools/misc-test.py
test-audio: kernel
	python3 tools/audio-test.py
# Intel ICH AC'97 (QEMU's -device AC97; VirtualBox's default audio controller): same method as test-audio.
test-ac97: kernel
	python3 tools/ac97-test.py
.PHONY: test-ac97
# Sound Blaster 16 (ISA; VirtualBox's third audio controller): QEMU's -device sb16, same method.
test-sb16: kernel
	python3 tools/sb16-test.py
.PHONY: test-sb16

user: $(USER) $(BB_STAMP)

$(U):
	mkdir -p $@

ifneq ($(wildcard $(MINGW_GCC)),)
$(addprefix $(U)/,$(PL64_EXES)): $(U)/%.exe: tools/passlist/build/%.exe | $(U)
	cp $< $@
# 32-bit pass-list builds (tools/passlist/build32.sh)
$(addprefix $(U)/,$(PL32_EXES)): $(U)/%.exe: tools/passlist/build32/%.exe | $(U)
	cp $< $@

# a resource script next to the C file is compiled with windres and linked in
$(U)/ct_resources.exe: nt-user/c-tests/ct_resources.c nt-user/c-tests/ct_resources.rc | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH sh -c 'x86_64-w64-mingw32-windres -O coff -i nt-user/c-tests/ct_resources.rc -o build/ct_resources_rc.o && $(MINGW_GCC) -O2 -o $@ nt-user/c-tests/ct_resources.c build/ct_resources_rc.o'
UCRT_RULE = PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -D_UCRT -o $@ $< -lucrt -ladvapi32 -luser32 -lgdi32
$(U)/ct_controls.exe: nt-user/c-tests/ct_controls.c nt-user/c-tests/ct_controls.rc | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH sh -c 'cd nt-user/c-tests && x86_64-w64-mingw32-windres -O coff -i ct_controls.rc -o ../../build/ct_controls_rc.o && cd ../.. && $(MINGW_GCC) -O2 -mwindows -o $@ nt-user/c-tests/ct_controls.c build/ct_controls_rc.o -luser32 -lgdi32'
$(U)/ct_shellfs.exe: nt-user/c-tests/ct_shellfs.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lcomctl32 -lshell32 -luser32 -lgdi32
$(U)/ct_tabdb.exe: nt-user/c-tests/ct_tabdb.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lcomctl32 -luser32 -lgdi32
$(U)/ct_drives.exe: nt-user/c-tests/ct_drives.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lshell32 -luser32 -lgdi32
$(U)/ct_controls2.exe: nt-user/c-tests/ct_controls2.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lcomctl32 -luser32 -lgdi32
$(U)/ct_comdlg.exe: nt-user/c-tests/ct_comdlg.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lcomdlg32 -luser32 -lgdi32
$(U)/ct_ustdio.exe: nt-user/c-tests/ct_stdio.c | $(U)
	$(UCRT_RULE)
$(U)/ct_uwide.exe: nt-user/c-tests/ct_uwide.c | $(U)
	$(UCRT_RULE)
$(U)/ct_version.exe: nt-user/c-tests/ct_version.c nt-user/c-tests/ct_version.rc | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH sh -c 'x86_64-w64-mingw32-windres -O coff -i nt-user/c-tests/ct_version.rc -o build/ct_version_rc.o && $(MINGW_GCC) -O2 -o $@ nt-user/c-tests/ct_version.c build/ct_version_rc.o -lversion'
$(U)/ct_version2.exe: nt-user/c-tests/ct_version2.c nt-user/c-tests/ct_version.rc | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH sh -c 'x86_64-w64-mingw32-windres -O coff -i nt-user/c-tests/ct_version.rc -o build/ct_version_rc.o && $(MINGW_GCC) -O2 -o $@ nt-user/c-tests/ct_version2.c build/ct_version_rc.o -lversion'
$(U)/ct_gdi.exe: nt-user/c-tests/ct_gdi.c nt-user/c-tests/ct_gdi.rc nt-user/c-tests/t.ico nt-user/c-tests/t.bmp | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH sh -c 'cd nt-user/c-tests && x86_64-w64-mingw32-windres -O coff -i ct_gdi.rc -o ../../build/ct_gdi_rc.o && cd ../.. && $(MINGW_GCC) -O1 -o $@ nt-user/c-tests/ct_gdi.c build/ct_gdi_rc.o -lgdi32 -luser32'
$(U)/ct_d3d11.exe: nt-user/c-tests/ct_d3d11.c nt-user/c-tests/ct_d3d11_shaders.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d11 -ldxgi -ldxguid -luuid -lgdi32 -luser32
$(U)/ct_d3d11_hlsl.exe: nt-user/c-tests/ct_d3d11_hlsl.c nt-user/c-tests/ct_d3d11_hlsl.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d11 -ldxguid -luuid -lm
$(U)/ct_d3d11_tess.exe: nt-user/c-tests/ct_d3d11_tess.c nt-user/c-tests/ct_d3d11_tess.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d11 -ldxguid -luuid -lm
$(U)/ct_d3d11_ctx.exe: nt-user/c-tests/ct_d3d11_ctx.c nt-user/c-tests/ct_d3d11_ctx.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d11 -ldxguid -luuid -lm
$(U)/ct_dxgi12.exe: nt-user/c-tests/ct_dxgi12.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d11 -ldxgi -ldxguid -luuid -lgdi32 -luser32
$(U)/ct_d3d9_msaa.exe: nt-user/c-tests/ct_d3d9_msaa.c nt-user/c-tests/ct_d3d9_util.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d9 -ldxguid -lgdi32 -luser32 -lm
$(U)/ct_d3d9_srgb.exe: nt-user/c-tests/ct_d3d9_srgb.c nt-user/c-tests/ct_d3d9_util.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d9 -ldxguid -lgdi32 -luser32 -lm
$(U)/ct_d3d9_instancing.exe: nt-user/c-tests/ct_d3d9_instancing.c nt-user/c-tests/ct_d3d9_util.h nt-user/c-tests/ct_d3d9_ext_hlsl.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d9 -ldxguid -lgdi32 -luser32 -lm
$(U)/ct_d3d9_ex.exe: nt-user/c-tests/ct_d3d9_ex.c nt-user/c-tests/ct_d3d9_util.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d9 -ldxguid -lgdi32 -luser32 -lm
$(U)/ct_d3d9_sm3.exe: nt-user/c-tests/ct_d3d9_sm3.c nt-user/c-tests/ct_d3d9_util.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d9 -ldxguid -lgdi32 -luser32 -lm
$(U)/ct_d3d11_bc.exe: nt-user/c-tests/ct_d3d11_bc.c nt-user/c-tests/ct_d3d11_bc.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d11 -ldxguid -luuid -lm
$(U)/ct_wgl.exe: nt-user/c-tests/ct_wgl.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lopengl32 -lgdi32 -luser32
$(U)/ct_shlwapi.exe: nt-user/c-tests/ct_shlwapi.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lshlwapi -ladvapi32
$(U)/ct_winsock.exe: nt-user/c-tests/ct_winsock.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lws2_32
$(U)/ct_winmm2.exe: nt-user/c-tests/ct_winmm2.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lwinmm
$(U)/ct_winsock2.exe: nt-user/c-tests/ct_winsock2.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lws2_32
$(U)/ct_cxx.exe: nt-user/c-tests/ct_cxx.cpp | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(CURDIR)/tools/mingw/root/usr/bin/x86_64-w64-mingw32-g++-win32 -O2 -o $@ $< -static-libgcc -static-libstdc++
$(U)/ct_gdi2.exe: nt-user/c-tests/ct_gdi2.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -luser32 -lgdi32 -lmsimg32
$(U)/ct_gdiplus.exe: nt-user/c-tests/ct_gdiplus.c nt-user/c-tests/gp_flat.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lgdiplus -lgdi32 -luser32
$(U)/ct_dwrite.exe: nt-user/c-tests/ct_dwrite.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ldwrite
$(U)/ct_gdi2bench.exe: nt-user/c-tests/ct_gdi2bench.c nt-user/c-tests/gp_flat.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lgdi32 -luser32 -lmsimg32 -lgdiplus
$(U)/gdi2demo.exe: nt-user/c-tests/gdi2demo.c nt-user/c-tests/gp_flat.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -mwindows -o $@ $< -lgdi32 -luser32 -lmsimg32 -lgdiplus
# games-load (docs/GAMES-LOAD.md)
$(U)/ct_gamesys.exe: nt-user/c-tests/ct_gamesys.c nt-user/c-tests/ct_gamesys.rc | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH sh -c 'x86_64-w64-mingw32-windres -O coff -i nt-user/c-tests/ct_gamesys.rc -o build/ct_gamesys_rc.o && $(MINGW_GCC) -O1 -o $@ nt-user/c-tests/ct_gamesys.c build/ct_gamesys_rc.o -ladvapi32 -lbcrypt -lgdi32 -luser32 -lole32 -lshell32 -limm32 -lws2_32 -luuid'
$(U)/ct_usp10.exe: nt-user/c-tests/ct_usp10.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O1 -o $@ $< -lusp10 -lgdi32 -luser32
# API sprint (docs/API-SPRINT.md)
$(U)/ct_api2.exe: nt-user/c-tests/ct_api2.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O1 -o $@ $< -luser32 -lgdi32 -ladvapi32 -lole32 -loleaut32 -lws2_32
# COM runtime test (docs/COM.md): the in-process server comsrv.dll is registered and used by ct_com.exe
$(U)/comsrv.dll: nt-user/c-tests/comsrv_dll.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O1 -shared -o $@ $< -lole32 -luuid -ladvapi32
$(U)/ct_com.exe: nt-user/c-tests/ct_com.c $(U)/comsrv.dll | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O1 -o $@ $< -lole32 -loleaut32 -luuid -luser32 -ladvapi32
$(U)/regsvr32.exe: nt-user/c-tests/regsvr32.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -municode -o $@ $< -lole32
$(U)/ct_combench.exe: nt-user/c-tests/ct_combench.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lole32 -luuid
$(U)/ct_oleaut.exe: nt-user/c-tests/ct_oleaut.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O1 -o $@ $< -loleaut32 -lole32 -luuid
$(U)/ct_rt_sys.exe: nt-user/c-tests/ct_rt_sys.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lws2_32 -ladvapi32
# Windows audio tests (docs/AUDIO.md; run with a sound device by tools/winaudio-test.py, skipped without one)
AUDIO_LIBS := -lwinmm -ldsound -lole32 -ldxguid -luuid -lm
$(U)/ct_audio.exe: nt-user/c-tests/ct_audio.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -Wall -o $@ $< $(AUDIO_LIBS)
# ct_mixer: device-level winmm volume = system master volume (docs/SOUND.md; run by hand in a VM with a sound card, see tools/sound-test.py)
$(U)/ct_mixer.exe: nt-user/c-tests/ct_mixer.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -Wall -o $@ $< -lwinmm -lm
# TLS (docs/TLS.md): WinHTTP + schannel + crypt32 and WinINet (their headers cannot be included together), 64- and 32-bit builds
$(U)/ct_tls.exe: nt-user/c-tests/ct_tls.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lwinhttp -lsecur32 -lcrypt32 -lws2_32 -lbcrypt
$(U)/ct_tls_inet.exe: nt-user/c-tests/ct_tls_inet.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lwininet
$(U)/ct_wininet.exe: nt-user/c-tests/ct_wininet.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lwininet -ladvapi32
$(U)/ct32_wininet.exe: nt-user/c-tests/ct_wininet.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -lwininet -ladvapi32
$(U)/ct32_tls.exe: nt-user/c-tests/ct_tls.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -lwinhttp -lsecur32 -lcrypt32 -lws2_32
$(U)/ct32_tls_inet.exe: nt-user/c-tests/ct_tls_inet.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -lwininet
$(U)/ct32_net1.exe: nt-user/c-tests/ct_net1.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -lcrypt32 -lws2_32 -liphlpapi
# docs/NET1.md: system certificate store, interface table, name resolution (64-bit; the 32-bit build is ct32_net1 below)
$(U)/ct_net1.exe: nt-user/c-tests/ct_net1.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lcrypt32 -lws2_32 -liphlpapi
$(U)/ct_%.exe: nt-user/c-tests/ct_%.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ladvapi32 -luser32 -lgdi32
endif

ifneq ($(wildcard $(MINGW32_GCC)),)
MINGW32_ENV = PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH
# the 64-bit C tests that are portable run unchanged as 32-bit programs (same expected output files)
$(U)/ct32_hello.exe: nt-user/c-tests/ct_hello.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $<
$(U)/ct32_stdio.exe: nt-user/c-tests/ct_stdio.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $<
$(U)/ct32_text.exe: nt-user/c-tests/ct_text.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -lm
# linked at 0x7fd00000 where our msvcrt.dll prefers to be: one of them has to be relocated by pe_load
$(U)/ct32_reloc.exe: nt-user/c-tests/ct_hello.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wl,--image-base=0x7fd00000 -o $@ $<
# kernelbase.dll (docs/KERNELBASE.md): linked against the DLL itself, so the program imports from kernelbase.dll by name
$(U)/ct_kernelbase.exe: nt-user/c-tests/ct_kernelbase.c $(U)/kernelbase.dll | $(U)
	$(MINGW32_ENV) $(MINGW_GCC) -O2 -Wall -o $@ $< $(U)/kernelbase.dll
$(U)/ct32_kernelbase.exe: nt-user/c-tests/ct_kernelbase.c $(U)/wow_kernelbase.dll | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -Wl,--enable-stdcall-fixup -o $@ $< $(U)/wow_kernelbase.dll
$(U)/ct_apiext.exe: nt-user/c-tests/ct_apiext.c | $(U)
	$(MINGW32_ENV) $(MINGW_GCC) -O2 -Wall -o $@ $< -luser32 -lgdi32 -ladvapi32
$(U)/ct32_apiext.exe: nt-user/c-tests/ct_apiext.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -o $@ $< -luser32 -lgdi32 -ladvapi32
$(U)/ct32_k32.exe: nt-user/c-tests/ct32_k32.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -o $@ $<
# stage 2b: dynamic loading, threads, SEH (docs/WOW64.md): programs, two DLLs (one imports the other) and one whose DllMain refuses
$(U)/ct32_dyn.exe: nt-user/c-tests/ct32_dyn.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -o $@ $<
$(U)/ct32_seh.exe: nt-user/c-tests/ct32_seh.c nt-user/c-tests/ct32_try.h | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -Wno-array-bounds -o $@ $<
$(U)/ct32_thr.exe: nt-user/c-tests/ct32_thr.c nt-user/c-tests/ct32_try.h | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -Wno-array-bounds -o $@ $<
$(U)/ct32_dll2.dll: nt-user/c-tests/ct32_dll2.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -shared -o $@ $<
$(U)/ct32_dll.dll: nt-user/c-tests/ct32_dll.c nt-user/c-tests/ct32_dll.def $(U)/ct32_dll2.dll | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -shared -o $@ nt-user/c-tests/ct32_dll.c nt-user/c-tests/ct32_dll.def $(U)/ct32_dll2.dll
$(U)/ct32_dllfail.dll: nt-user/c-tests/ct32_dllfail.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -shared -o $@ $<
# stage 3: processes, pipes, thread control (docs/WOW64.md, "Stage 3 log"); ct32_process / ct32_pipe are the 64-bit tests' sources
$(U)/ct32_audio.exe: nt-user/c-tests/ct_audio.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -o $@ $< $(AUDIO_LIBS)
$(U)/ct32_winsock.exe: nt-user/c-tests/ct_winsock.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -lws2_32
$(U)/ct32_winsock2.exe: nt-user/c-tests/ct_winsock2.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -DNO_IOCP -o $@ $< -lws2_32
$(U)/ct32_advapi.exe: nt-user/c-tests/ct_advapi.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -DNO_REG -o $@ $< -ladvapi32
$(U)/ct32_rt_crt.exe: nt-user/c-tests/ct32_rt_crt.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $<
$(U)/ct32_process.exe: nt-user/c-tests/ct_process.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $<
$(U)/ct32_pipe.exe: nt-user/c-tests/ct_pipe.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $<
$(U)/ct32_tmppath.exe: nt-user/c-tests/ct32_tmppath.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $<
$(U)/ct32_xproc.exe: nt-user/c-tests/ct_xproc.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $<
$(U)/ct32_thrctl.exe: nt-user/c-tests/ct32_thrctl.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -o $@ $<
# stage 4 (docs/WIN32.md): thread contexts, APCs, named pipes, cross-process DuplicateHandle, inheritance
$(U)/ct32_stage4.exe: nt-user/c-tests/ct32_stage4.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -o $@ $<
$(U)/ct32_cxx.exe: nt-user/c-tests/ct_cxx.cpp | $(U)
	$(MINGW32_ENV) $(CURDIR)/tools/mingw/root/usr/bin/i686-w64-mingw32-g++-win32 -O2 -o $@ $< -static-libgcc -static-libstdc++
$(U)/ct32_wgl.exe: nt-user/c-tests/ct_wgl.c nt-user/c-tests/ct32_unbuf.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< nt-user/c-tests/ct32_unbuf.c -lopengl32 -lgdi32 -luser32
$(U)/ct32_d3d11.exe: nt-user/c-tests/ct_d3d11.c nt-user/c-tests/ct_d3d11_shaders.h nt-user/c-tests/ct32_unbuf.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< nt-user/c-tests/ct32_unbuf.c -ld3d11 -ldxgi -ldxguid -luuid -lgdi32 -luser32
$(U)/ct32_d3d11_tess.exe: nt-user/c-tests/ct_d3d11_tess.c nt-user/c-tests/ct_d3d11_tess.h nt-user/c-tests/ct32_unbuf.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ nt-user/c-tests/ct_d3d11_tess.c nt-user/c-tests/ct32_unbuf.c -ld3d11 -ldxguid -luuid -lm
$(U)/ct32_d3d11_ctx.exe: nt-user/c-tests/ct_d3d11_ctx.c nt-user/c-tests/ct_d3d11_ctx.h nt-user/c-tests/ct32_unbuf.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ nt-user/c-tests/ct_d3d11_ctx.c nt-user/c-tests/ct32_unbuf.c -ld3d11 -ldxguid -luuid -lm
$(U)/ct32_d3d11_bc.exe: nt-user/c-tests/ct_d3d11_bc.c nt-user/c-tests/ct_d3d11_bc.h nt-user/c-tests/ct32_unbuf.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ nt-user/c-tests/ct_d3d11_bc.c nt-user/c-tests/ct32_unbuf.c -ld3d11 -ldxguid -luuid -lm
$(U)/ct32_dxgi12.exe: nt-user/c-tests/ct_dxgi12.c  nt-user/c-tests/ct32_unbuf.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ nt-user/c-tests/ct_dxgi12.c nt-user/c-tests/ct32_unbuf.c -ld3d11 -ldxgi -ldxguid -luuid -lgdi32 -luser32
$(U)/ct32_inno.exe: nt-user/c-tests/ct32_inno.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O1 -Wall -o $@ $< -lole32 -loleaut32 -luuid
$(U)/ct32_vm.exe: nt-user/c-tests/ct32_vm.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O1 -Wall -o $@ $<
$(U)/ct32_msvcseh.exe: nt-user/c-tests/ct32_msvcseh.c nt-user/c-tests/ct32_try.h | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O1 -Wall -o $@ $<
$(U)/ct32_cxx4.exe: nt-user/c-tests/ct_cxx4.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $<
# stage 2c: the GUI path (32-bit user32 / gdi32 / advapi32).  ct32_gdi and ct32_registry include the 64-bit tests' sources.
$(U)/ct32_gui.exe: nt-user/c-tests/ct32_gui.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -mwindows -o $@ $< -luser32 -lgdi32
$(U)/ct32_keys.exe: nt-user/c-tests/ct_keys.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -luser32 -lgdi32
$(U)/ct32_shellfs.exe: nt-user/c-tests/ct_shellfs.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -lcomctl32 -lshell32 -luser32 -lgdi32
$(U)/ct32_controls2.exe: nt-user/c-tests/ct_controls2.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -lcomctl32 -luser32 -lgdi32
$(U)/ct_dinput.exe: nt-user/c-tests/ct_dinput.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ldinput8 -ldxguid -lxinput1_4 -luser32
$(U)/ct32_dinput.exe: nt-user/c-tests/ct_dinput.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -ldinput8 -ldxguid -lxinput1_4 -luser32
$(U)/ct32_gameinput.exe: nt-user/c-tests/ct_gameinput.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -luser32 -lgdi32
$(U)/ct32_comdlg.exe: nt-user/c-tests/ct_comdlg.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -lcomdlg32 -luser32 -lgdi32
$(U)/ct32_gdi.exe: nt-user/c-tests/ct32_gdi.c nt-user/c-tests/ct_gdi.c nt-user/c-tests/ct_gdi.rc nt-user/c-tests/t.ico nt-user/c-tests/t.bmp | $(U)
	$(MINGW32_ENV) sh -c 'cd nt-user/c-tests && i686-w64-mingw32-windres --preprocessor=i686-w64-mingw32-gcc-win32 --preprocessor-arg=-E --preprocessor-arg=-xc-header --preprocessor-arg=-DRC_INVOKED -O coff -i ct_gdi.rc -o ../../build/ct32_gdi_rc.o && cd ../.. && $(MINGW32_GCC) -O1 -o $@ nt-user/c-tests/ct32_gdi.c build/ct32_gdi_rc.o -lgdi32 -luser32'
$(U)/ct32_gdi2.exe: nt-user/c-tests/ct32_gdi2.c nt-user/c-tests/ct_gdi2.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O1 -o $@ $< -lgdi32 -luser32 -lmsimg32
$(U)/ct32_gdiplus.exe: nt-user/c-tests/ct32_gdiplus.c nt-user/c-tests/ct_gdiplus.c nt-user/c-tests/gp_flat.h | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O1 -o $@ $< -lgdiplus -lgdi32 -luser32
$(U)/ct32_dwrite.exe: nt-user/c-tests/ct32_dwrite.c nt-user/c-tests/ct_dwrite.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O1 -o $@ $< -ldwrite
$(U)/ct32_registry.exe: nt-user/c-tests/ct32_registry.c nt-user/c-tests/ct_registry.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< -ladvapi32
endif

# PE loader, our own ntdll.dll and their test images (Rust, built from nt-user/): see docs/NT-BRANCH.md.
NT_SRC := $(wildcard nt-user/*/src/*.rs nt-user/ole32/src/x64/*.rs nt-user/common/*.rs nt-user/*/Cargo.toml nt-user/*/.cargo/config.toml nt-user/pe-load/linker.ld)
NT_WIN := target/x86_64-pc-windows-msvc/release
HI_FLAGS := target.x86_64-pc-windows-msvc.rustflags=["-C","link-arg=/entry:start","-C","link-arg=/subsystem:console","-C","link-arg=/nodefaultlib","-C","link-arg=/fixed","-C","link-arg=/base:0x180000000"]
$(U)/pe_load: $(NT_SRC) nt-user/pe-load/gate/gate.bin | $(U)
	cd nt-user/pe-load && $(CARGO) build --release
	cp nt-user/pe-load/target/x86_64-unknown-none/release/pe_load $@
$(U)/hello.exe: $(NT_SRC) | $(U)
	cd nt-user/hello-pe && $(CARGO) build --release
	cp nt-user/hello-pe/$(NT_WIN)/hello.exe $@
$(U)/kernelbase.dll: $(NT_SRC) | $(U)
	cd nt-user/kernelbase && $(CARGO) build --release
	cp nt-user/kernelbase/$(NT_WIN)/kernelbase.dll $@
$(U)/ntdll.dll: $(NT_SRC) | $(U)
	cd nt-user/ntdll && $(CARGO) build --release
	cp nt-user/ntdll/$(NT_WIN)/ntdll.dll $@
$(U)/msvcrt.dll: $(NT_SRC) | $(U)
	cd nt-user/msvcrt && $(CARGO) build --release
	cp nt-user/msvcrt/$(NT_WIN)/msvcrt.dll $@
$(U)/advapi32.dll: $(NT_SRC) | $(U)
	cd nt-user/advapi32 && $(CARGO) build --release
	cp nt-user/advapi32/$(NT_WIN)/advapi32.dll $@
$(U)/comctl32.dll: $(NT_SRC) | $(U)
	cd nt-user/comctl32 && $(CARGO) build --release
	cp nt-user/comctl32/$(NT_WIN)/comctl32.dll $@
$(U)/riched20.dll: $(NT_SRC) nt-user/comctl32/src/cc.rs | $(U)
	cd nt-user/riched20 && $(CARGO) build --release
	cp nt-user/riched20/$(NT_WIN)/riched20.dll $@
$(U)/msftedit.dll: $(NT_SRC) nt-user/comctl32/src/cc.rs | $(U)
	cd nt-user/msftedit && $(CARGO) build --release
	cp nt-user/msftedit/$(NT_WIN)/msftedit.dll $@
$(U)/uxtheme.dll: $(NT_SRC) nt-user/wow/uxtheme_32/src/lib.rs | $(U)
	cd nt-user/uxtheme && $(CARGO) build --release
	cp nt-user/uxtheme/$(NT_WIN)/uxtheme.dll $@
$(U)/dwmapi.dll: $(NT_SRC) | $(U)
	cd nt-user/dwmapi && $(CARGO) build --release
	cp nt-user/dwmapi/$(NT_WIN)/dwmapi.dll $@
$(U)/shlwapi.dll: $(NT_SRC) | $(U)
	cd nt-user/shlwapi && $(CARGO) build --release
	cp nt-user/shlwapi/$(NT_WIN)/shlwapi.dll $@
$(U)/bcrypt.dll: $(NT_SRC) | $(U)
	cd nt-user/bcrypt && $(CARGO) build --release
	cp nt-user/bcrypt/$(NT_WIN)/bcrypt.dll $@
$(U)/bcryptprimitives.dll: $(NT_SRC) | $(U)
	cd nt-user/bcryptprimitives && $(CARGO) build --release
	cp nt-user/bcryptprimitives/$(NT_WIN)/bcryptprimitives.dll $@
$(U)/ws2_32.dll: $(NT_SRC) | $(U)
	cd nt-user/ws2_32 && $(CARGO) build --release
	cp nt-user/ws2_32/$(NT_WIN)/ws2_32.dll $@
$(U)/ole32.dll: $(NT_SRC) | $(U)
	cd nt-user/ole32 && $(CARGO) build --release
	cp nt-user/ole32/$(NT_WIN)/ole32.dll $@
# the COM runtime (docs/COM.md): ole32.dll forwards its shared exports here
$(U)/combase.dll: $(NT_SRC) | $(U)
	cd nt-user/combase && $(CARGO) build --release
	cp nt-user/combase/$(NT_WIN)/combase.dll $@
$(U)/shell32.dll: $(NT_SRC) | $(U)
	cd nt-user/shell32 && $(CARGO) build --release
	cp nt-user/shell32/$(NT_WIN)/shell32.dll $@
$(U)/winsys.dll: $(NT_SRC) | $(U)
	cd nt-user/winsys && $(CARGO) build --release
	cp nt-user/winsys/$(NT_WIN)/winsys.dll $@
# Windows audio (docs/AUDIO.md): winmm.dll holds the engine and waveOut / DirectSound / WASAPI / XAudio2 (the loader maps
# dsound, mmdevapi, xaudio2_*, x3daudio1_7, avrt to it); pomelo-audiod is the mixer daemon that owns /dev/dsp.
$(U)/winmm.dll: $(NT_SRC) | $(U)
	cd nt-user/winmm && $(CARGO) build --release
	cp nt-user/winmm/$(NT_WIN)/winmm.dll $@
$(U)/pomelo-audiod: nt-user/audiod/audiod.c | $(U)
	$(CC) -std=gnu11 -O2 -Wall -Wextra -static -o $@ $<
$(U)/imm32.dll: $(NT_SRC) | $(U)
	cd nt-user/imm32 && $(CARGO) build --release
	cp nt-user/imm32/$(NT_WIN)/imm32.dll $@
$(U)/gdiplus.dll: $(NT_SRC) $(wildcard nt-user/common/*.rs) | $(U)
	cd nt-user/gdiplus && $(CARGO) build --release
	cp nt-user/gdiplus/$(NT_WIN)/gdiplus.dll $@
$(U)/usp10.dll: $(NT_SRC) $(wildcard nt-user/common/*.rs) | $(U)
	cd nt-user/usp10 && $(CARGO) build --release
	cp nt-user/usp10/$(NT_WIN)/usp10.dll $@
$(U)/dwrite.dll: $(NT_SRC) $(wildcard nt-user/common/*.rs) | $(U)
	cd nt-user/dwrite && $(CARGO) build --release
	cp nt-user/dwrite/$(NT_WIN)/dwrite.dll $@
# a real NSIS installer (needs tools/nsis, makensis from the Ubuntu nsis package)
$(U)/pomelo-setup.exe: nt-user/nsis-test/t.nsi nt-user/nsis-test/readme.txt $(U)/ct_hello.exe | $(U)
	cd nt-user/nsis-test && NSISDIR=$(CURDIR)/tools/nsis/root/usr/share/nsis $(CURDIR)/tools/nsis/root/usr/bin/makensis -V1 -DPAYLOAD=$(CURDIR)/$(U)/ct_hello.exe t.nsi
	cp nt-user/nsis-test/pomelo-setup.exe $@
# opengl32.dll: thin client of pomelo-glserver (Mesa, built into the desktop image); see docs/WGL.md
$(U)/opengl32.dll: $(NT_SRC) | $(U)
	cd nt-user/opengl32 && $(CARGO) build --release
	cp nt-user/opengl32/$(NT_WIN)/opengl32.dll $@
# dinput8.dll and xinput (docs/GAMES-INPUT.md); xinput1_4 / 1_3 / 9_1_0 are the same DLL under three names
$(U)/dinput8.dll: $(NT_SRC) $(wildcard nt-user/dinput8/src/*.rs) | $(U)
	cd nt-user/dinput8 && $(CARGO) build --release
	cp nt-user/dinput8/$(NT_WIN)/dinput8.dll $@
$(U)/xinput1_4.dll: $(NT_SRC) $(wildcard nt-user/xinput/src/*.rs) | $(U)
	cd nt-user/xinput && $(CARGO) build --release
	cp nt-user/xinput/$(NT_WIN)/xinput.dll $@
$(U)/xinput1_3.dll $(U)/xinput9_1_0.dll: $(U)/xinput1_4.dll
	cp $< $@
$(U)/wow_dinput8.dll: $(WOW_SRC) $(wildcard nt-user/dinput8/src/*.rs) | $(U)
	cd nt-user/wow/dinput8_32 && $(CARGO) build --release
	cp nt-user/wow/dinput8_32/$(WOW_WIN)/dinput8.dll $@
$(U)/wow_xinput1_4.dll: $(WOW_SRC) $(wildcard nt-user/xinput/src/*.rs) | $(U)
	cd nt-user/wow/xinput_32 && $(CARGO) build --release
	cp nt-user/wow/xinput_32/$(WOW_WIN)/xinput.dll $@
$(U)/wow_xinput1_3.dll $(U)/wow_xinput9_1_0.dll: $(U)/wow_xinput1_4.dll
	cp $< $@
# dxgi.dll and d3d11.dll: Direct3D 11 on top of opengl32.dll / pomelo-glserver; see docs/D3D.md
$(U)/dxgi.dll: $(NT_SRC) | $(U)
	cd nt-user/dxgi && $(CARGO) build --release
	cp nt-user/dxgi/$(NT_WIN)/dxgi.dll $@
$(U)/d3d11.dll: $(NT_SRC) | $(U)
	cd nt-user/d3d11 && $(CARGO) build --release
	cp nt-user/d3d11/$(NT_WIN)/d3d11.dll $@
# d3d9.dll: Direct3D 9 on top of opengl32.dll / pomelo-glserver; see docs/D3D.md
$(U)/d3d9.dll: $(NT_SRC) | $(U)
	cd nt-user/d3d9 && $(CARGO) build --release
	cp nt-user/d3d9/$(NT_WIN)/d3d9.dll $@
$(U)/ct_d3d9.exe: nt-user/c-tests/ct_d3d9.c nt-user/c-tests/ct_d3d9_hlsl.h | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -ld3d9 -ldxguid -lgdi32 -luser32 -lm
$(U)/msi.dll: $(NT_SRC) $(wildcard nt-user/msi/src/core/*.rs) | $(U)
	cd nt-user/msi && $(CARGO) build --release
	cp nt-user/msi/$(NT_WIN)/msi.dll $@
$(U)/msiexec.exe: nt-user/msiexec/msiexec.c $(U)/msi.dll | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lmsi
# the dialog host of msiexec (docs/PUTTYMSI.md) is a DLL loaded on demand: user32 / gdi32 / comctl32 stay out of silent installs
$(U)/msiui.dll: nt-user/msiexec/msiui.c $(U)/msi.dll | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -Wall -shared -o $@ $< -lmsi -lcomctl32 -luser32 -lgdi32
# script custom actions (docs/MSI.md): JScript on Duktape (MIT), an own VBScript interpreter, the Session object over pipes
$(U)/msiscript.exe: nt-user/msica/msiscript.c nt-user/msica/host.c nt-user/msica/vbs.c nt-user/msica/js.c nt-user/msica/carpc.c nt-user/msica/host.h nt-user/msica/carpc.h nt-user/msica/duktape/duktape.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -Os -std=gnu99 -o $@ nt-user/msica/msiscript.c nt-user/msica/host.c nt-user/msica/vbs.c nt-user/msica/js.c nt-user/msica/carpc.c nt-user/msica/duktape/duktape.c -lm
$(U)/sc.exe: nt-user/msiexec/sc.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -municode -o $@ $<
$(U)/svcd.exe: nt-user/msi/test/svcd.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $<
# 32-bit custom action server (docs/MSI.md): msica32.exe + a proxy msi.dll that forwards the Msi* calls to msiexec over pipes
ifneq ($(wildcard $(MINGW32_GCC)),)
$(U)/msica32.exe: nt-user/msica/msica32.c nt-user/msica/carpc.c nt-user/msica/carpc.h | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ nt-user/msica/msica32.c nt-user/msica/carpc.c
$(U)/msi32.dll: nt-user/msica/msi32.c nt-user/msica/carpc.c nt-user/msica/carpc.h | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -shared -Wl,--kill-at -o $@ nt-user/msica/msi32.c nt-user/msica/carpc.c -lkernel32
endif
$(U)/ct_msi2.exe: nt-user/c-tests/ct_msi2.c $(U)/msi.dll | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lmsi
# MSI2 test packages (rollback, DLL custom actions, registration actions, a transform): built by nt-user/msi/test/mkmsi.py
$(U)/pomelo-fail.msi: nt-user/msi/test/mkmsi.py nt-user/msi/test/mkmst.py nt-user/msi/test/pomelo_ca.c nt-user/msi/test/msi_helper.c $(U)/pomelo-test.msi | $(U)
	PATH=$(CURDIR)/tools/msitools/root/usr/bin:$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/msitools/root/usr/lib/x86_64-linux-gnu:$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH python3 nt-user/msi/test/mkmsi.py $(CURDIR) $(CURDIR)/$(U)
$(U)/pomelo-dllca.msi $(U)/pomelo-reg.msi $(U)/pomelo-tx.mst $(U)/pomelo-script.msi $(U)/pomelo-svc.msi: $(U)/pomelo-fail.msi $(U)/svcd.exe
# patch test packages (docs/MSI.md, "Patches"): a base product and whole-file / delta patches
$(U)/pomelo-patchbase.msi $(U)/pomelo-patch.msp $(U)/pomelo-deltapatch.msp: nt-user/msi/test/mkmsp.py nt-user/msi/test/mkmst.py nt-user/msi/test/readme.txt | $(U)
	PATH=$(CURDIR)/tools/msitools/root/usr/bin:$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/msitools/root/usr/lib/x86_64-linux-gnu:$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH python3 nt-user/msi/test/mkmsp.py $(CURDIR) $(CURDIR)/$(U)
	@rm -rf $(U)/msp-work
$(U)/ct_msi.exe: nt-user/c-tests/ct_msi.c $(U)/msi.dll | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o $@ $< -lmsi
# test package: built with wixl from nt-user/msi/test/pomelo.wxs (a helper program in a cabinet, registry, shortcut, ini, conditions, custom actions)
$(U)/pomelo-test.msi: nt-user/msi/test/pomelo.wxs nt-user/msi/test/readme.txt nt-user/msi/test/data.cfg nt-user/msi/test/msi_helper.c | $(U)
	seq 1 40000 > nt-user/msi/test/big.txt
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -o nt-user/msi/test/msi-helper.exe nt-user/msi/test/msi_helper.c
	cd nt-user/msi/test && LD_LIBRARY_PATH=$(CURDIR)/tools/msitools/root/usr/lib/x86_64-linux-gnu $(CURDIR)/tools/msitools/root/usr/bin/wixl -D Version=1.2.3 -D ProdId='{5E8C2A34-7B1D-4B7F-9A21-3C4D5E6F7A81}' -D ProdName='Pomelo MSI Test' -o $(CURDIR)/$@ pomelo.wxs 2>&1 | grep -v CRITICAL || true
	@rm -rf nt-user/msi/test/Binary; test -s $@
# the same package as an older product (other ProductCode, version 1.0.0) for the upgrade test
$(U)/pomelo-old.msi: $(U)/pomelo-test.msi | $(U)
	cd nt-user/msi/test && LD_LIBRARY_PATH=$(CURDIR)/tools/msitools/root/usr/lib/x86_64-linux-gnu $(CURDIR)/tools/msitools/root/usr/bin/wixl -D Version=1.0.0 -D ProdId='{5E8C2A34-7B1D-4B7F-9A21-3C4D5E6F7A99}' -D ProdName='Pomelo MSI Test Old' -o $(CURDIR)/$@ pomelo.wxs 2>&1 | grep -v CRITICAL || true
	@test -s $@
$(U)/7z-test.msi: tools/msi/7z2409-x64.msi | $(U)
	cp $< $@
$(U)/putty64.msi: tools/apps/dl/putty-msi/putty-64bit-0.85-installer.msi | $(U)
	cp $< $@
$(U)/putty32.msi: tools/apps/dl/putty-msi/putty-0.85-installer.msi | $(U)
	cp $< $@
$(U)/version.dll: $(NT_SRC) | $(U)
	cd nt-user/version && $(CARGO) build --release
	cp nt-user/version/$(NT_WIN)/version.dll $@
$(U)/kernel32.dll: $(NT_SRC) | $(U)
	cd nt-user/kernel32 && $(CARGO) build --release
	cp nt-user/kernel32/$(NT_WIN)/kernel32.dll $@
$(U)/oleaut32.dll: $(NT_SRC) | $(U)
	cd nt-user/oleaut32 && $(CARGO) build --release
	cp nt-user/oleaut32/$(NT_WIN)/oleaut32.dll $@
$(U)/comdlg32.dll: $(NT_SRC) | $(U)
	cd nt-user/comdlg32 && $(CARGO) build --release
	cp nt-user/comdlg32/$(NT_WIN)/comdlg32.dll $@
# 32-bit DLLs (target i686-pc-windows-msvc): nt-user/wow/*, sharing sources with the 64-bit crates
WOW_SRC := $(wildcard nt-user/wow/*/src/*.rs nt-user/wow/*/Cargo.toml nt-user/wow/*/.cargo/config.toml nt-user/wow/common/*.rs nt-user/common/crt.rs nt-user/msvcrt/src/*.rs)
WOW_WIN := target/i686-pc-windows-msvc/release
$(U)/wow_kernelbase.dll: $(WOW_SRC) $(wildcard nt-user/kernelbase/src/*.rs) | $(U)
	cd nt-user/wow/kernelbase_32 && $(CARGO) build --release
	cp nt-user/wow/kernelbase_32/$(WOW_WIN)/kernelbase.dll $@
$(U)/wow_ntdll.dll: $(WOW_SRC) | $(U)
	cd nt-user/wow/ntdll32 && $(CARGO) build --release
	cp nt-user/wow/ntdll32/$(WOW_WIN)/ntdll.dll $@
$(U)/wow_kernel32.dll: $(WOW_SRC) | $(U)
	cd nt-user/wow/kernel32 && $(CARGO) build --release
	cp nt-user/wow/kernel32/$(WOW_WIN)/kernel32.dll $@
$(U)/wow_msvcrt.dll: $(WOW_SRC) | $(U)
	cd nt-user/wow/msvcrt32 && $(CARGO) build --release
	cp nt-user/wow/msvcrt32/$(WOW_WIN)/msvcrt.dll $@
# stage 2c: the 32-bit GUI DLLs share the sources of the 64-bit ones (nt-user/<name>/src), see nt-user/wow/<name>/Cargo.toml
WOW_GUI_SRC := $(WOW_SRC) $(wildcard nt-user/user32/src/*.rs nt-user/gdi32/src/*.rs nt-user/advapi32/src/*.rs nt-user/comctl32/src/*.rs nt-user/riched20/src/*.rs nt-user/shell32/src/*.rs nt-user/shlwapi/src/*.rs nt-user/ws2_32/src/*.rs nt-user/version/src/*.rs nt-user/comdlg32/src/*.rs nt-user/ole32/src/*.rs nt-user/common/*.rs nt-user/opengl32/src/*.rs nt-user/dxgi/src/*.rs nt-user/d3d11/src/*.rs nt-user/gdiplus/src/*.rs nt-user/dwrite/src/*.rs) $(wildcard nt-user/winmm/src/*.rs nt-user/winsys/src/*.rs nt-user/dwmapi/src/*.rs)
define WOW_GUI_DLL
$$(U)/wow_$(1).dll: $$(WOW_GUI_SRC) | $$(U)
	cd nt-user/wow/$(2) && $$(CARGO) build --release
	cp nt-user/wow/$(2)/$$(WOW_WIN)/$(1).dll $$@
endef
$(eval $(call WOW_GUI_DLL,user32,user32_32))
$(eval $(call WOW_GUI_DLL,gdi32,gdi32_32))
$(eval $(call WOW_GUI_DLL,advapi32,advapi32_32))
$(eval $(call WOW_GUI_DLL,comctl32,comctl32_32))
$(eval $(call WOW_GUI_DLL,riched20,riched20_32))
$(eval $(call WOW_GUI_DLL,msftedit,msftedit_32))
$(eval $(call WOW_GUI_DLL,shell32,shell32_32))
$(eval $(call WOW_GUI_DLL,shlwapi,shlwapi32))
$(eval $(call WOW_GUI_DLL,version,version32))
$(eval $(call WOW_GUI_DLL,ole32,ole32_32))
$(eval $(call WOW_GUI_DLL,oleaut32,oleaut32_32))
$(eval $(call WOW_GUI_DLL,netapi32,netapi32_32))
$(eval $(call WOW_GUI_DLL,mpr,mpr32))
$(eval $(call WOW_GUI_DLL,wtsapi32,wtsapi32_32))
$(eval $(call WOW_GUI_DLL,imm32,imm32_32))
$(eval $(call WOW_GUI_DLL,gdiplus,gdiplus_32))
$(eval $(call WOW_GUI_DLL,dwrite,dwrite_32))
$(eval $(call WOW_GUI_DLL,uxtheme,uxtheme_32))
$(eval $(call WOW_GUI_DLL,shfolder,shfolder_32))
$(eval $(call WOW_GUI_DLL,shcore,shcore_32))
$(eval $(call WOW_GUI_DLL,rstrtmgr,rstrtmgr_32))
$(eval $(call WOW_GUI_DLL,ws2_32,ws2_32_32))
$(eval $(call WOW_GUI_DLL,winsys,winsys_32))
$(eval $(call WOW_GUI_DLL,dwmapi,dwmapi_32))
$(eval $(call WOW_GUI_DLL,comdlg32,comdlg32_32))
# stage 3: OpenGL and Direct3D 11 for PE32 programs (same sources as the 64-bit DLLs, docs/WOW64.md "Stage 3 log")
$(eval $(call WOW_GUI_DLL,opengl32,opengl32_32))
$(eval $(call WOW_GUI_DLL,dxgi,dxgi_32))
$(eval $(call WOW_GUI_DLL,d3d11,d3d11_32))
$(eval $(call WOW_GUI_DLL,winmm,winmm_32))
# games-dd: 32-bit Direct3D 9, DirectDraw, d3dcompiler stub (docs/GAMES-DD.md)
GDD_SRC := $(wildcard nt-user/d3d9/src/*.rs nt-user/ddraw/src/*.rs nt-user/d3dcompiler_47/src/*.rs nt-user/common/*.rs nt-user/wow/d3d9_32/Cargo.toml nt-user/wow/ddraw_32/Cargo.toml nt-user/wow/d3dcompiler_47_32/Cargo.toml)
$(U)/wow_d3d9.dll: $(GDD_SRC) | $(U)
	cd nt-user/wow/d3d9_32 && $(CARGO) build --release
	cp nt-user/wow/d3d9_32/$(WOW_WIN)/d3d9.dll $@
$(U)/wow_ddraw.dll: $(GDD_SRC) | $(U)
	cd nt-user/wow/ddraw_32 && $(CARGO) build --release
	cp nt-user/wow/ddraw_32/$(WOW_WIN)/ddraw.dll $@
$(U)/wow_d3dcompiler_47.dll: $(GDD_SRC) | $(U)
	cd nt-user/wow/d3dcompiler_47_32 && $(CARGO) build --release
	cp nt-user/wow/d3dcompiler_47_32/$(WOW_WIN)/d3dcompiler_47.dll $@
$(U)/ddraw.dll: $(GDD_SRC) | $(U)
	cd nt-user/ddraw && $(CARGO) build --release
	cp nt-user/ddraw/$(NT_WIN)/ddraw.dll $@
$(U)/d3dcompiler_47.dll: $(GDD_SRC) | $(U)
	cd nt-user/d3dcompiler_47 && $(CARGO) build --release
	cp nt-user/d3dcompiler_47/$(NT_WIN)/d3dcompiler_47.dll $@
# -s: the initramfs lives in the test guest's RAM, which is nearly full (see MEM above): no symbol tables in these tests
GDD_D3D9_LIBS := -s -ld3d9 -ldxguid -lgdi32 -luser32 -lm
$(U)/ct32_d3d9.exe: nt-user/c-tests/ct_d3d9.c nt-user/c-tests/ct_d3d9_hlsl.h nt-user/c-tests/ct32_unbuf.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ nt-user/c-tests/ct_d3d9.c nt-user/c-tests/ct32_unbuf.c $(GDD_D3D9_LIBS)
$(U)/ct32_d3d9_%.exe: nt-user/c-tests/ct_d3d9_%.c nt-user/c-tests/ct_d3d9_util.h nt-user/c-tests/ct_d3d9_ext_hlsl.h nt-user/c-tests/ct32_unbuf.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -o $@ $< nt-user/c-tests/ct32_unbuf.c $(GDD_D3D9_LIBS)
$(U)/ct_ddraw.exe: nt-user/c-tests/ct_ddraw.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -Wall -o $@ $< -s -lddraw -ldxguid -lgdi32 -luser32
$(U)/ct32_ddraw.exe: nt-user/c-tests/ct_ddraw.c nt-user/c-tests/ct32_unbuf.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -o $@ $< nt-user/c-tests/ct32_unbuf.c -s -lddraw -ldxguid -lgdi32 -luser32
$(U)/ct_d3dcompiler.exe: nt-user/c-tests/ct_d3dcompiler.c | $(U)
	PATH=$(CURDIR)/tools/mingw/root/usr/bin:$$PATH LD_LIBRARY_PATH=$(CURDIR)/tools/mingw/root/usr/lib/x86_64-linux-gnu:$$LD_LIBRARY_PATH $(MINGW_GCC) -O2 -Wall -o $@ $< -s -ld3dcompiler_47 -ldxguid
$(U)/ct32_d3dcompiler.exe: nt-user/c-tests/ct_d3dcompiler.c nt-user/c-tests/ct32_unbuf.c | $(U)
	$(MINGW32_ENV) $(MINGW32_GCC) -O2 -Wall -o $@ $< nt-user/c-tests/ct32_unbuf.c -s -ld3dcompiler_47 -ldxguid
$(U)/hello3.exe: $(NT_SRC) | $(U)
	cd nt-user/hello3 && $(CARGO) build --release
	cp nt-user/hello3/$(NT_WIN)/hello3.exe $@
$(U)/hello4.exe: $(NT_SRC) | $(U)
	cd nt-user/hello4 && $(CARGO) build --release
	cp nt-user/hello4/$(NT_WIN)/hello4.exe $@
$(U)/user32.dll: $(NT_SRC) | $(U)
	cd nt-user/user32 && $(CARGO) build --release
	cp nt-user/user32/$(NT_WIN)/user32.dll $@
$(U)/gdi32.dll: $(NT_SRC) | $(U)
	cd nt-user/gdi32 && $(CARGO) build --release
	cp nt-user/gdi32/$(NT_WIN)/gdi32.dll $@
$(U)/hello5.exe: $(NT_SRC) | $(U)
	cd nt-user/hello5 && $(CARGO) build --release
	cp nt-user/hello5/$(NT_WIN)/hello5.exe $@
$(U)/hello6.exe: $(NT_SRC) | $(U)
	cd nt-user/hello6 && $(CARGO) build --release
	cp nt-user/hello6/$(NT_WIN)/hello6.exe $@
$(U)/testdll.dll: $(NT_SRC) | $(U)
	cd nt-user/testdll && $(CARGO) build --release
	cp nt-user/testdll/$(NT_WIN)/testdll.dll $@
$(U)/chaindll.dll: $(NT_SRC) | $(U)
	cd nt-user/chaindll && $(CARGO) build --release
	cp nt-user/chaindll/$(NT_WIN)/chaindll.dll $@
$(U)/faildll.dll: $(NT_SRC) | $(U)
	cd nt-user/faildll && $(CARGO) build --release
	cp nt-user/faildll/$(NT_WIN)/faildll.dll $@
$(U)/baddll.dll: $(NT_SRC) | $(U)
	cd nt-user/baddll && $(CARGO) build --release
	cp nt-user/baddll/$(NT_WIN)/baddll.dll $@
$(U)/hello7.exe: $(NT_SRC) | $(U)
	cd nt-user/hello7 && $(CARGO) build --release
	cp nt-user/hello7/$(NT_WIN)/hello7.exe $@
$(U)/hello16.exe: $(NT_SRC) | $(U)
	cd nt-user/hello16 && $(CARGO) build --release
	cp nt-user/hello16/$(NT_WIN)/hello16.exe $@
$(U)/ntapi1.exe: $(NT_SRC) | $(U)
	cd nt-user/ntapi1 && $(CARGO) build --release
	cp nt-user/ntapi1/$(NT_WIN)/ntapi1.exe $@
$(U)/ntapi2.exe: $(NT_SRC) | $(U)
	cd nt-user/ntapi2 && $(CARGO) build --release
	cp nt-user/ntapi2/$(NT_WIN)/ntapi2.exe $@

$(U)/hello14.exe: $(NT_SRC) | $(U)
	cd nt-user/hello14 && $(CARGO) build --release
	cp nt-user/hello14/$(NT_WIN)/hello14.exe $@

$(U)/hello13.exe: $(NT_SRC) | $(U)
	cd nt-user/hello13 && $(CARGO) build --release
	cp nt-user/hello13/$(NT_WIN)/hello13.exe $@

$(U)/hello12.exe: $(NT_SRC) | $(U)
	cd nt-user/hello12 && $(CARGO) build --release
	cp nt-user/hello12/$(NT_WIN)/hello12.exe $@

$(U)/hello11.exe: $(NT_SRC) | $(U)
	cd nt-user/hello11 && $(CARGO) build --release
	cp nt-user/hello11/$(NT_WIN)/hello11.exe $@

$(U)/hello8.exe: $(NT_SRC) | $(U)
	cd nt-user/hello8 && $(CARGO) build --release
	cp nt-user/hello8/$(NT_WIN)/hello8.exe $@
$(U)/fwddll.dll: $(NT_SRC) | $(U)
	cd nt-user/fwddll && $(CARGO) build --release
	cp nt-user/fwddll/$(NT_WIN)/fwddll.dll $@
$(U)/lazydll.dll: $(NT_SRC) | $(U)
	cd nt-user/lazydll && $(CARGO) build --release
	cp nt-user/lazydll/$(NT_WIN)/lazydll.dll $@
$(U)/usefwd.dll: $(NT_SRC) | $(U)
	cd nt-user/usefwd && $(CARGO) build --release
	cp nt-user/usefwd/$(NT_WIN)/usefwd.dll $@
$(U)/cyc1.dll: $(NT_SRC) | $(U)
	cd nt-user/cyc1 && $(CARGO) build --release
	cp nt-user/cyc1/$(NT_WIN)/cyc1.dll $@
$(U)/cyc2.dll: $(NT_SRC) | $(U)
	cd nt-user/cyc2 && $(CARGO) build --release
	cp nt-user/cyc2/$(NT_WIN)/cyc2.dll $@
$(U)/tlsdll.dll: $(NT_SRC) | $(U)
	cd nt-user/tlsdll && $(CARGO) build --release
	cp nt-user/tlsdll/$(NT_WIN)/tlsdll.dll $@
$(U)/hello9.exe: $(NT_SRC) | $(U)
	cd nt-user/hello9 && $(CARGO) build --release
	cp nt-user/hello9/$(NT_WIN)/hello9.exe $@
$(U)/bench_c: user/bench_c.c | $(U)
	$(CC) -std=gnu11 -O2 -Wall -Wextra -static -fno-pie -no-pie -pthread -o $@ $<
$(U)/bench_net: user/bench_net.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<
$(U)/bench_init: user/bench_init.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<
$(U)/bench.exe: $(NT_SRC) | $(U)
	cd nt-user/bench && $(CARGO) build --release
	cp nt-user/bench/$(NT_WIN)/bench.exe $@
$(U)/hello2.exe: $(NT_SRC) | $(U)
	cd nt-user/hello2 && $(CARGO) build --release
	cp nt-user/hello2/$(NT_WIN)/hello2.exe $@
# Same program linked at ntdll.dll's preferred base, so the loader must relocate ntdll.dll.
$(U)/hello2_hi.exe: $(NT_SRC) | $(U)
	cd nt-user/hello2 && $(CARGO) build --release --target-dir target-hi --config '$(HI_FLAGS)'
	cp nt-user/hello2/target-hi/x86_64-pc-windows-msvc/release/hello2.exe $@

$(U)/hello_raw: user/hello_raw.c | $(U)
	$(CC) $(RAW_CFLAGS) -o $@ $<

$(U)/hello_libc: user/hello_libc.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<

# Same program as a position-independent static executable (ET_DYN): exercises PIE ASLR.
$(U)/hello_pie: user/hello_libc.c | $(U)
	$(CC) -std=gnu11 -O2 -Wall -Wextra -fPIE -static-pie -o $@ $<

$(U)/mem: user/mem.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<

$(U)/sec_abi: user/sec_abi.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<

$(U)/crash_%: user/crash.c | $(U)
	$(CC) $(RAW_CFLAGS) -DCRASH_$(shell echo $* | tr a-z A-Z) -o $@ $<

$(U)/spin: user/crash.c | $(U)
	$(CC) $(RAW_CFLAGS) -DSPIN -o $@ $<

$(U)/t_%: user/t_%.c user/test.h user/sock.h user/bench_fs.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<

# Tiny udev: coldplug, udev database, /dev symlinks, libudev-format re-broadcast.
$(U)/pomelo-udevd: user/pomelo-udevd.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<

# TLS engine of the Windows layer (OpenSSL, static; docs/TLS.md): a unix-socket daemon + a small HTTPS test server.
$(U)/pomelo-tlsd: nt-user/tlsd/tlsd.c | $(U)
	$(CC) -Os -Wall -static -ffunction-sections -fdata-sections -Wl,--gc-sections -s -o $@ $< -lssl -lcrypto -ldl -pthread

# Frame buffer graphics demo (run it from the shell under `make gui`).
$(U)/fbdemo: user/fbdemo.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<

# Multiprocessor tests / soak / benchmarks (tools/smpx-test.py, `make test-smpx`); not part of the init suite.
# SMP phase B tests (static, pthreads).
$(U)/t_smp_parallel: user/t_smp_parallel.c user/test.h | $(U)
	$(CC) $(LIBC_CFLAGS) -pthread -fno-pie -no-pie -o $@ $<

$(U)/t_smp_stress: user/t_smp_stress.c user/test.h | $(U)
	$(CC) $(LIBC_CFLAGS) -pthread -fno-pie -no-pie -o $@ $<

$(U)/t_nice: user/t_nice.c user/test.h | $(U)
	$(CC) $(LIBC_CFLAGS) -pthread -fno-pie -no-pie -o $@ $<

$(U)/t_caps: user/t_caps.c user/test.h | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<

$(U)/t_prio_bench: user/t_prio_bench.c | $(U)
	$(CC) $(LIBC_CFLAGS) -pthread -fno-pie -no-pie -o $@ $<

# /dev/kvm (docs/virtualization.md): standard KVM ABI from the host's <linux/kvm.h>; also runs on a Linux host.
$(U)/t_kvm: user/t_kvm.c user/test.h | $(U)
	$(CC) $(DYN_CFLAGS) -pthread -o $@ $<

$(U)/t_avx: user/t_avx.c user/test.h | $(U)
	$(CC) $(LIBC_CFLAGS) -pthread -fno-pie -no-pie -o $@ $<

$(U)/ai_init: user/ai_init.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<

$(U)/t_smpx: user/t_smpx.c | $(U)
	$(CC) $(LIBC_CFLAGS) -pthread -fno-pie -no-pie -Wno-unused-result -o $@ $<

# Static pthreads: a different TLS / thread-descriptor setup path than the dynamic build.
$(U)/t_thread_static: user/t_thread.c user/test.h | $(U)
	$(CC) $(LIBC_CFLAGS) -pthread -fno-pie -no-pie -DTHREAD_STATIC -o $@ $<

# --- driver host ---------------------------------------------------------------
# The real Linux e1000 driver, compiled unmodified from the reference tree next to
# our own shim (GPL-2.0 together).  Nothing from the Linux tree is copied here.
# The read-only reference tree if present, otherwise the parts we compile are unpacked from the tarball.
# The tarball is taken from ../upstream-cache when it is there; otherwise it is downloaded once from
# kernel.org into build/dl and checked against the SHA-256 kernel.org publishes for it.
LINUX_TARBALL ?= $(if $(wildcard $(KROOT)/upstream-cache/linux-7.3.5.tar.xz),$(KROOT)/upstream-cache/linux-7.3.5.tar.xz,build/dl/linux-7.3.5.tar.xz)
LINUX_URL     ?= https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.3.5.tar.xz
LINUX_SHA256  := 8f293f83d54f0b7b9be56863ebc5e4ea79d73e530b4ae55c572be97ef39f0990
build/dl/linux-7.3.5.tar.xz:
	mkdir -p build/dl
	curl -fL --retry 3 -o $@.part $(LINUX_URL)
	echo "$(LINUX_SHA256)  $@.part" | sha256sum -c -
	mv $@.part $@
# fonts staged into the test image for the GDI text tests (docs/GDI2.md); the tests need Liberation + WenQuanYi
# GDI2_CJK=1 also stages the 5 MB WenQuanYi collection (CJK checks of the GDI tests; off by default: the 256 MiB test guest is tight)
FONTSRC ?= $(KROOT)/pomelo-desktop-build/sysroot/usr/share/fonts/truetype
LINUX_SRC ?= $(if $(wildcard $(KROOT)/reference/linux-7.3.5/Makefile),$(KROOT)/reference/linux-7.3.5,build/linux-7.3.5)
build/linux-7.3.5/COPYING: | $(LINUX_TARBALL)
	mkdir -p build && tar -C build -xJf $(LINUX_TARBALL) --wildcards 'linux-7.3.5/drivers/net/ethernet/intel/e1000/*' 'linux-7.3.5/include/*' 'linux-7.3.5/arch/um/*' 'linux-7.3.5/arch/x86/*' 'linux-7.3.5/net/wireless/*' 'linux-7.3.5/net/mac80211/*' 'linux-7.3.5/lib/*' 'linux-7.3.5/mm/*.h' 'linux-7.3.5/drivers/net/wireless/*' 'linux-7.3.5/scripts/*' 'linux-7.3.5/net/core/tso.c' 'linux-7.3.5/COPYING'

E1000_SRC := $(LINUX_SRC)/drivers/net/ethernet/intel/e1000
# Without the full reference tree the Linux sources come out of the tarball before anything else:
# make builds this included stamp first (download + unpack) and then re-reads the makefiles, so the
# source lists taken with $(wildcard) below (user/wifihost/build.mk) see the unpacked files.
ifeq ($(LINUX_SRC),build/linux-7.3.5)
ifeq ($(filter clean,$(MAKECMDGOALS)),)
build/linux-7.3.5/.unpacked.mk: build/linux-7.3.5/COPYING
	touch $@
include build/linux-7.3.5/.unpacked.mk
endif
endif
DH        := user/drvhost
DHB       := build/drvhost
DH_COMMON := -std=gnu11 -O2 -fno-strict-aliasing -fwrapv -fno-pic -fno-pie -fno-stack-protector -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -I$(DH)/include -I$(DH)
E1000_OBJS := $(addprefix $(DHB)/,e1000_main.o e1000_hw.o e1000_param.o)
$(DHB):
	mkdir -p $@
$(DHB)/e1000_%.o: Makefile $(E1000_SRC)/e1000_%.c $(DH)/include/linux/shim.h $(DH)/include/linux/shim_net.h | $(DHB)
	$(CC) -c $(DH_COMMON) -w -Werror=implicit-function-declaration -include $(DH)/include/linux/shim.h -I$(E1000_SRC) -o $@ $(filter %.c,$^)
$(DHB)/%.o: Makefile $(DH)/%.c $(DH)/shim.h $(DH)/include/linux/shim.h $(DH)/include/linux/shim_net.h | $(DHB)
	$(CC) -c $(DH_COMMON) -Wall -Wno-unused -o $@ $(filter %.c,$^)
$(U)/e1000_host: $(E1000_OBJS) $(DHB)/shim.o $(DHB)/host.o $(DHB)/stubs.o $(DHB)/module_load.o $(DHB)/ksyms.o | $(U)
	$(CC) -static -no-pie -o $@ $^

# The same host without the driver: loads a prebuilt module (ELF relocatable) at run time.
# ksyms.c is the table of shim symbols the module may import (generated from the shim object).
$(DHB)/ksyms.c: tools/mkksyms.py $(DHB)/shim.o $(DHB)/host.o
	$(PYTHON) tools/mkksyms.py $@ $(DHB)/shim.o
$(DHB)/ksyms.o: $(DHB)/ksyms.c $(DH)/module_load.h | $(DHB)
	$(CC) -c $(DH_COMMON) -I$(DH) -w -o $@ $<
# e1000.ko: the same unmodified driver objects, linked relocatably like a Kbuild module.
$(DHB)/e1000.ko: $(E1000_OBJS) $(DHB)/stubs.o
	ld -r -o $@ $^
$(U)/drvhost: $(DHB)/shim.o $(DHB)/host.o $(DHB)/module_load.o $(DHB)/ksyms.o | $(U)
	$(CC) -static -no-pie -o $@ $^
$(U)/t_drvhost: user/t_drvhost.c user/test.h $(DH)/devhost_abi.h | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -Iuser -o $@ $<
$(U)/t_wifibridge: user/t_wifibridge.c $(DH)/pcibridge.c $(DH)/pcibridge.h user/test.h $(DH)/devhost_abi.h | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -Iuser -o $@ $< $(DH)/pcibridge.c
$(U)/drvhost-diag: user/drvhost_diag.c $(DH)/netproxy_abi.h | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -Iuser -o $@ $<
$(U)/t_sniff: user/t_sniff.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<
$(U)/t_wifixfer: user/t_wifixfer.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<
$(U)/t_apd: user/t_apd.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<
$(U)/t_genl: user/t_genl.c user/test.h $(DH)/devhost_abi.h $(DH)/netproxy_abi.h | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -Iuser -o $@ $<

include user/wifihost/build.mk

# --- dynamically linked programs ---------------------------------------------
# The compiler's defaults on purpose: a dynamic PIE, exactly what a distro ships.
$(U)/hello_dyn: user/hello_libc.c | $(U)
	$(CC) $(DYN_CFLAGS) -o $@ $<

# Same pty test as the static one, through glibc's dynamic openpty/forkpty/ptsname_r.
$(U)/t_pty_dyn: user/t_pty.c user/test.h | $(U)
	$(CC) $(DYN_CFLAGS) -DPTY_DYNAMIC -o $@ $<

$(U)/hello_dyn_nopie: user/hello_libc.c | $(U)
	$(CC) $(DYN_CFLAGS) -fno-pie -no-pie -o $@ $<

$(U)/t_atomic: user/t_atomic.c user/test.h | $(U)
	$(CC) $(DYN_CFLAGS) -pthread -o $@ $< -latomic

$(U)/t_dl: user/t_dl.c user/test.h | $(U)
	$(CC) $(DYN_CFLAGS) -o $@ $< -ldl

$(U)/t_thread: user/t_thread.c user/test.h | $(U)
	$(CC) $(DYN_CFLAGS) -pthread -o $@ $<

$(U)/t_stress_threads: user/t_stress_threads.c user/test.h | $(U)
	$(CC) $(DYN_CFLAGS) -pthread -o $@ $<

$(U)/t_wayland_ipc: user/t_wayland_ipc.c user/test.h user/sock.h | $(U)
	$(CC) $(DYN_CFLAGS) -o $@ $<

$(U)/t_drm: user/t_drm.c user/test.h | $(U)
	$(CC) $(DYN_CFLAGS) -I$(DRM_ROOT)/usr/include -I$(DRM_ROOT)/usr/include/libdrm -o $@ $< -l:libdrm.so.2

$(U)/t_sync: user/t_sync.c user/test.h | $(U)
	$(CC) $(DYN_CFLAGS) -I$(DRM_ROOT)/usr/include -I$(DRM_ROOT)/usr/include/libdrm -o $@ $< -l:libdrm.so.2

$(U)/modetest $(U)/proptest $(U)/vbltest: $(U)/%: $(DRM_ROOT)/usr/bin/% | $(U)
	cp -L $< $@

$(U)/probe: user/probe.c | $(U)
	$(CC) $(DYN_CFLAGS) -I$(DRM_ROOT)/usr/include -I$(DRM_ROOT)/usr/include/libdrm -o $@ $< -l:libdrm.so.2

$(U)/t_alsa: user/t_alsa.c user/test.h | $(U)
	$(CC) $(DYN_CFLAGS) -o $@ $< -ldl

$(U)/$(HOST_PROG): $(HOST_BIN) | $(U)
	cp -L $< $@

$(U)/initrd: user/initrd.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<

$(U)/pinit: user/pinit.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<

# Graphical session supervisor of the installed system (init service desktop.service).
$(U)/pomelo-desktop-session: user/pomelo-desktop.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<

$(U)/init: user/init.c | $(U)
	$(CC) $(LIBC_CFLAGS) $(INIT_DEFS) -fno-pie -no-pie -o $@ $<

# --- busybox (optional but on by default) ------------------------------------
# The stamp is always produced, so a failed download never breaks the build; what
# matters downstream is whether $(U)/busybox exists. Delete the stamp to retry.
# The .deb is fetched into its own directory and only unpacked (dpkg -x), never installed.
$(BB_STAMP): Makefile | $(U)
	@rm -f $(U)/busybox; for a in $(BB_APPLETS); do rm -f "$(U)/$$a"; done
	@if [ "$(BUSYBOX)" != 1 ]; then \
	    echo "busybox: disabled (BUSYBOX=$(BUSYBOX))"; \
	else \
	    if [ ! -x $(BB_BIN) ]; then \
	        rm -rf $(BB_DIR) && mkdir -p $(BB_DIR) && \
	        ( cd $(BB_DIR) && apt-get download busybox-static >/dev/null 2>&1 ) && \
	        dpkg -x $(BB_DIR)/busybox-static_*.deb $(BB_DIR)/root || true; \
	    fi; \
	    if [ -x $(BB_BIN) ]; then \
	        cp $(BB_BIN) $(U)/busybox && \
	        for a in $(BB_APPLETS); do ln -s busybox "$(U)/$$a"; done && \
	        echo "busybox: installed with $(words $(BB_APPLETS)) applet links"; \
	    else \
	        echo "busybox: download unavailable, building without it (shell tests will be skipped)"; \
	    fi; \
	fi
	@echo "$(BUSYBOX)" > $@

# --- rootfs + initramfs ------------------------------------------------------
# The kernel embeds exactly one archive, so test and interactive images cannot
# coexist; this stamp changes only when MODE or BUSYBOX differ from the last build
# and forces the rootfs (hence the cpio, hence the kernel) to be rebuilt.
build/mode.stamp: FORCE
	@mkdir -p build
	@echo "$(MODE) busybox=$(BUSYBOX) initramfs=$(INITRAMFS)" | cmp -s - $@ || echo "$(MODE) busybox=$(BUSYBOX) initramfs=$(INITRAMFS)" > $@

$(BB_STAMP): build/mode.stamp

# Always staged from scratch so stale files can never linger in the image.
# ONLY="name ..." makes the image run just those tests (a development shortcut, see /etc/pomelo-only in user/init.c)
ONLY ?=
build/only.stamp: FORCE
	@mkdir -p build
	@echo "$(ONLY)" | cmp -s - $@ || echo "$(ONLY)" > $@

build/rootfs.stamp: build/only.stamp tools/slim-rootfs.sh tools/prio-mon.sh $(if $(filter slim,$(INITRAMFS)),$(U)/initrd) $(wildcard nt-user/nsis-test/*.sh nt-user/msi/test/*.sh nt-user/inno-test/* nt-user/c-tests/*.out tools/apps/run/* tools/apps/run/*/* tools/sshtest/* tools/net1/*) $(USER) $(DHB)/e1000.ko $(BB_STAMP) build/mode.stamp Makefile tools/mklibs.py $(wildcard tools/inno/stage/*) $(wildcard tools/dotnet/stage/.stamp nt-user/dotnet-test/*)
	rm -rf $(ROOTFS)
	mkdir -p $(ROOTFS)/bin $(ROOTFS)/etc $(ROOTFS)/tmp $(ROOTFS)/root
	mkdir -p "$(ROOTFS)/c/Windows/System32" "$(ROOTFS)/c/Users/pomelo/Desktop" "$(ROOTFS)/c/Users/pomelo/Documents" \
	    "$(ROOTFS)/c/Users/pomelo/Downloads" "$(ROOTFS)/c/Users/pomelo/AppData/Roaming" "$(ROOTFS)/c/Users/pomelo/AppData/Local" \
	    "$(ROOTFS)/c/Program Files" "$(ROOTFS)/c/Program Files (x86)" "$(ROOTFS)/c/ProgramData"
	cp $(addprefix $(U)/,ntdll.dll kernel32.dll user32.dll gdi32.dll opengl32.dll dxgi.dll d3d11.dll d3d9.dll msvcrt.dll advapi32.dll version.dll comctl32.dll riched20.dll msftedit.dll uxtheme.dll dwmapi.dll usp10.dll ole32.dll combase.dll shell32.dll shlwapi.dll bcrypt.dll bcryptprimitives.dll ws2_32.dll msi.dll comdlg32.dll oleaut32.dll imm32.dll gdiplus.dll dwrite.dll winsys.dll winmm.dll dinput8.dll xinput1_4.dll xinput1_3.dll xinput9_1_0.dll pe_load) "$(ROOTFS)/c/Windows/System32/"
	cp $(U)/kernelbase.dll "$(ROOTFS)/c/Windows/System32/kernelbase.dll"
	@if [ -f $(U)/regsvr32.exe ]; then cp $(U)/regsvr32.exe "$(ROOTFS)/c/Windows/System32/regsvr32.exe"; fi
	@if [ -f $(U)/msiexec.exe ]; then cp $(U)/msiexec.exe "$(ROOTFS)/c/Windows/System32/msiexec.exe"; cp $(U)/msiui.dll "$(ROOTFS)/c/Windows/System32/msiui.dll"; cp $(U)/sc.exe "$(ROOTFS)/c/Windows/System32/sc.exe"; cp $(U)/msiscript.exe "$(ROOTFS)/c/Windows/System32/msiscript.exe"; fi
	@if [ -f $(U)/msica32.exe ]; then mkdir -p "$(ROOTFS)/c/Windows/SysWOW64" && cp $(U)/msica32.exe "$(ROOTFS)/c/Windows/SysWOW64/msica32.exe" && cp $(U)/msi32.dll "$(ROOTFS)/c/Windows/SysWOW64/msi.dll"; fi
	mkdir -p $(ROOTFS)/etc/fonts/conf.d && cp nt-user/msi/fontconfig/60-pomelo-windows-fonts.conf $(ROOTFS)/etc/fonts/conf.d/
	mkdir -p "$(ROOTFS)/c/Windows/SysWOW64" && for d in ntdll kernel32 msvcrt user32 gdi32 advapi32 comctl32 riched20 msftedit comdlg32 shell32 shlwapi version opengl32 dxgi d3d11 ole32 oleaut32 netapi32 mpr wtsapi32 imm32 gdiplus dwrite uxtheme shfolder shcore rstrtmgr ws2_32 winsys dwmapi winmm dinput8 xinput1_4 xinput1_3 xinput9_1_0; do cp $(U)/wow_$$d.dll "$(ROOTFS)/c/Windows/SysWOW64/$$d.dll"; done
	cp $(U)/wow_kernelbase.dll "$(ROOTFS)/c/Windows/SysWOW64/kernelbase.dll"
	mkdir -p $(ROOTFS)/ctests && cp nt-user/tlsd/tls-test.sh $(ROOTFS)/ctests/
	cp tools/net1/net1_curl.sh tools/net1/net1_python.sh $(ROOTFS)/ctests/
	mkdir -p $(ROOTFS)/etc/ssl/certs $(ROOTFS)/etc/ssl/pomelo-test $(ROOTFS)/run && cp nt-user/tlsd/ca-bundle.crt $(ROOTFS)/etc/ssl/certs/ca-certificates.crt \
	    && python3 tools/tls/gen-test-pki.py build/tlstest && cp build/tlstest/* $(ROOTFS)/etc/ssl/pomelo-test/
	cp $(U)/ddraw.dll $(U)/d3dcompiler_47.dll "$(ROOTFS)/c/Windows/System32/" && for d in d3d9 ddraw d3dcompiler_47; do cp $(U)/wow_$$d.dll "$(ROOTFS)/c/Windows/SysWOW64/$$d.dll"; done && for v in 43 46; do cp $(U)/d3dcompiler_47.dll "$(ROOTFS)/c/Windows/System32/d3dcompiler_$$v.dll"; cp $(U)/wow_d3dcompiler_47.dll "$(ROOTFS)/c/Windows/SysWOW64/d3dcompiler_$$v.dll"; done
	mkdir -p $(ROOTFS)/ctests && cp nt-user/c-tests/*.out nt-user/nsis-test/*.sh nt-user/msi/test/*.sh $(ROOTFS)/ctests/ 2>/dev/null || true
	@if [ -n "$(INNO_FILES)" ]; then mkdir -p $(ROOTFS)/inno && cp nt-user/inno-test/* $(ROOTFS)/inno/ && cp tools/inno/dl/innosetup-6.0.5.exe $(ROOTFS)/inno/ && \
	    mkdir -p $(ROOTFS)/inno/app && cp tools/inno/stage/* $(ROOTFS)/inno/app/ ; fi
	@if [ -n "$(SSHTEST)" ]; then sh tools/sshtest/stage.sh "$(ROOTFS)" build/debroot; fi
	mkdir -p $(ROOTFS)/passlist && cp tools/passlist/tests/* $(ROOTFS)/passlist/ 2>/dev/null || true
	@if [ -f "$(FONTSRC)/liberation/LiberationSans-Regular.ttf" ]; then mkdir -p $(ROOTFS)/usr/share/fonts/truetype/liberation $(ROOTFS)/usr/share/fonts/truetype/wqy && \
	    for f in LiberationSans-Regular LiberationSans-Bold LiberationSans-Italic LiberationSerif-Regular LiberationMono-Regular; do cp "$(FONTSRC)/liberation/$$f.ttf" $(ROOTFS)/usr/share/fonts/truetype/liberation/; done && \
	    [ -z "$(GDI2_CJK)" ] || cp "$(FONTSRC)/wqy/wqy-microhei.ttc" $(ROOTFS)/usr/share/fonts/truetype/wqy/ 2>/dev/null || true; fi
	@if [ -f $(U)/gdi2demo.exe ]; then mkdir -p $(ROOTFS)/c/Apps && cp $(U)/gdi2demo.exe $(ROOTFS)/c/Apps/gdi2demo.exe; fi
	@if [ -d tools/apps/run ]; then mkdir -p $(ROOTFS)/c/Apps && cp -r tools/apps/run/* $(ROOTFS)/c/Apps/; fi
	@if [ -x tools/dotnet/stage/usr/bin/mono ]; then cp -a tools/dotnet/stage/. $(ROOTFS)/ && rm -f $(ROOTFS)/.stamp && mkdir -p $(ROOTFS)/dotnet-test && cp nt-user/dotnet-test/* $(ROOTFS)/dotnet-test/; fi
	@if [ -f tools/python-embed/python.exe ]; then mkdir -p $(ROOTFS)/c/Python312 && cp tools/python-embed/* $(ROOTFS)/c/Python312/; fi
	cp $(U)/init $(ROOTFS)/init
	mkdir -p $(ROOTFS)/lib/modules && cp $(DHB)/e1000.ko $(ROOTFS)/lib/modules/e1000.ko
	cp $(addprefix $(U)/,$(PROGS)) $(ROOTFS)/bin/
	cp tools/prio-mon.sh $(ROOTFS)/bin/prio_mon.sh && chmod +x $(ROOTFS)/bin/prio_mon.sh
	-@$(MAKE) --no-print-directory pfs-tools
	@if [ -x $(U)/mkfs.pomelofs ]; then cp $(U)/mkfs.pomelofs $(ROOTFS)/bin/mkfs.pomelofs; fi
	@if [ -x $(U)/busybox ]; then \
	    cp $(U)/busybox $(ROOTFS)/bin/busybox && \
	    for a in $(BB_APPLETS); do ln -s busybox "$(ROOTFS)/bin/$$a"; done; \
	fi
	$(PYTHON) tools/mklibs.py --rootfs $(ROOTFS) --cc "$(CC)" --allow "$(DYN_LIBS)" \
	    --dlopen "$(DYN_DLOPEN)" $(addprefix $(U)/,$(DYN_PROGS))
	@if [ -x build/gpiod/root/usr/bin/gpioinfo ]; then \
	    mkdir -p $(ROOTFS)/gpiod/bin $(ROOTFS)/gpiod/lib && cp build/gpiod/root/usr/bin/gpio* $(ROOTFS)/gpiod/bin/ && \
	    cp build/gpiod/root/usr/lib/x86_64-linux-gnu/libgpiod.so.2.2.2 $(ROOTFS)/gpiod/lib/libgpiod.so.2; fi
	@if [ -n "$(ALSA_LIB)" ] && [ -f $(ALSA_CONF)/alsa.conf ]; then \
	    mkdir -p $(ROOTFS)/usr/share/alsa/cards && cp -r $(ALSA_CONF)/alsa.conf $(ALSA_CONF)/pcm $(ALSA_CONF)/ctl $(ROOTFS)/usr/share/alsa/ && \
	    cp $(ALSA_CONF)/cards/aliases.conf $(ROOTFS)/usr/share/alsa/cards/; fi
	@if [ -n "$(ONLY)" ] && [ "$(MODE)" = test ]; then echo "$(ONLY)" > $(ROOTFS)/etc/pomelo-only; fi
	printf 'root:x:0:0:root:/root:/bin/sh\n' > $(ROOTFS)/etc/passwd
	printf 'root:x:0:\n' > $(ROOTFS)/etc/group
	printf 'pomelo\n' > $(ROOTFS)/etc/hostname
	printf '127.0.0.1 localhost pomelo\n::1 localhost ip6-localhost\n' > $(ROOTFS)/etc/hosts
	printf 'hosts: files dns\npasswd: files\ngroup: files\n' > $(ROOTFS)/etc/nsswitch.conf
	ln -s /proc/net/resolv.conf $(ROOTFS)/etc/resolv.conf
	printf 'tcp 6 TCP\nudp 17 UDP\nicmp 1 ICMP\nip 0 IP\n' > $(ROOTFS)/etc/protocols
	printf 'echo 7/tcp\nftp 21/tcp\nssh 22/tcp\ntelnet 23/tcp\nsmtp 25/tcp\ndomain 53/tcp\ndomain 53/udp\nhttp 80/tcp\nntp 123/udp\nhttps 443/tcp\n' > $(ROOTFS)/etc/services
	@if [ "$(MODE)" = shell ]; then touch $(ROOTFS)/etc/pomelo-interactive; echo "rootfs: interactive (shell) image"; fi
	@if [ "$(MODE)" = boot ]; then $(MAKE) --no-print-directory boot-rootfs; fi
	@if [ "$(MODE)" = diag ]; then $(MAKE) --no-print-directory diag-rootfs; fi
	@if [ "$(INITRAMFS)" = slim ]; then sh tools/slim-rootfs.sh $(ROOTFS) build/payload $(U)/initrd; fi
	@touch $@

# MODE=boot: the initramfs of an installed system is only /init (user/initrd.c) and a rescue shell.
.PHONY: boot-rootfs
$(POMELO_SH):
	mkdir -p build/debroot && for f in $(DEBS)/*.deb; do dpkg-deb -x $$f build/debroot; done

boot-rootfs: $(U)/initrd $(POMELO_SH)
	rm -rf $(ROOTFS)
	mkdir -p $(ROOTFS)/bin $(ROOTFS)/etc $(ROOTFS)/tmp $(ROOTFS)/dev $(ROOTFS)/proc $(ROOTFS)/sys $(ROOTFS)/run $(ROOTFS)/newroot
	cp $(U)/initrd $(ROOTFS)/init
	cp $(POMELO_SH) $(ROOTFS)/bin/sh
	@if [ -x $(U)/busybox ]; then cp $(U)/busybox $(ROOTFS)/bin/busybox && for a in ls cat mount umount mkdir rmdir ps dmesg dd cp mv rm ln sync grep sed head tail stat; do ln -s busybox $(ROOTFS)/bin/$$a; done; fi
	printf 'root:x:0:0:root:/:/bin/sh\n' > $(ROOTFS)/etc/passwd

rootfs: build/rootfs.stamp

# ROOTFS_OWNERS=<file>: ownership (and exact modes) for files in the image, see
# tools/mkcpio.py.  A `.cpio-owners` file at the top of the rootfs works too.
ROOTFS_OWNERS ?=
$(CPIO): build/rootfs.stamp tools/mkcpio.py $(ROOTFS_OWNERS)
	$(PYTHON) tools/mkcpio.py $(if $(ROOTFS_OWNERS),--owners $(ROOTFS_OWNERS)) $(ROOTFS) $@
	@if command -v cpio >/dev/null 2>&1; then \
	    n=$$(cpio -t --quiet < $@ | wc -l) && echo "cpio -t: $$n entries readable"; \
	fi

initramfs: $(CPIO)

# cargo tracks the include_bytes!() input itself, so a changed cpio rebuilds the kernel.
# The console font compiled into the kernel (8x16, from the host's console-setup fonts).
CONSOLE_FONT ?= /usr/share/consolefonts/Lat15-Terminus16.psf.gz
build/font8x16.bin: tools/mkfont.py $(CONSOLE_FONT)
	@mkdir -p build
	python3 tools/mkfont.py $(CONSOLE_FONT) $@

kernel: $(CPIO) build/font8x16.bin
	$(CARGO) build --release

# --- graphics ---------------------------------------------------------------
# `make gui` boots to the shell on a virtual screen (1024x768) with a keyboard.
# There is no window on this machine: watch it with a VNC viewer on
# 127.0.0.1:5901 (e.g. through `ssh -L 5901:127.0.0.1:5901 <host>`), or take
# pictures of it with `make screenshot` from another terminal.
GFXFLAGS := -device bochs-display -vnc 127.0.0.1:1 -monitor unix:build/qemu-monitor.sock,server,nowait
gui:
	$(MAKE) run MODE=shell QEMUFLAGS='$(QEMUFLAGS) $(GFXFLAGS)'

screenshot:
	python3 scripts/qmon.py build/qemu-monitor.sock screenshot build/screen.png

run: kernel
	@./scripts/qemu.sh $(QEMUFLAGS) -kernel $(KERNEL); status=$$?; \
	if [ $$status -eq 33 ] || [ $$status -eq 0 ]; then exit 0; else echo "qemu exit $$status"; exit 1; fi

# isa-debug-exit turns the kernel's verdict into QEMU's exit status: 33 = all good.
# Passing needs both: the kernel's verdict (init exited 0, nothing leaked) and
# init's own summary line showing that tests actually ran and none failed.
test: kernel
	@./scripts/qemu.sh $(QEMUFLAGS) -kernel $(KERNEL) > build/test.log 2>&1; status=$$?; \
	cat build/test.log; \
	if [ $$status -ne 33 ]; then echo "TEST FAILED (qemu exit $$status)"; exit 1; fi; \
	if ! grep -Eq '^=== init: [1-9][0-9]* passed, 0 failed' build/test.log; then \
		echo "TEST FAILED (no clean test summary from init)"; exit 1; fi; \
	if ! grep -q '^smp: $(SMP) cpus online' build/test.log; then \
		echo "TEST FAILED (expected $(SMP) cpus online)"; exit 1; fi; \
	echo "TEST PASSED"

# Interactive busybox shell on the serial console (the next `make test`/`make run`
# switches the image back to the test suite automatically).
shell:
	$(MAKE) run MODE=shell

# Run the suite natively on this Linux host: the tests only use the Linux ABI, so
# this validates them independently of the kernel. Pomelo-only tests print [skip].
# The second half runs dynamic tests through the *staged* ld.so with the staged
# library directory searched first and no ld.so.cache: proves those copies load and
# work. (It cannot prove the set is complete: ld.so still falls back to the host's
# default directories. Completeness is what mklibs.py's ldd check is for.)
STAGED_LD := $(ROOTFS)/lib64/ld-linux-x86-64.so.2 --inhibit-cache --library-path $(ROOTFS)/lib/x86_64-linux-gnu
# The disk test: an ext2 image per block size, t_disk as PID 1 checks it against the
# manifest inside the image. 33 = t_disk exited 0 and the kernel found no leaks.
DISK_IMAGES := build/disk/t1k.img build/disk/t4k.img
build/disk/t1k.img: tools/mkext2-test.py $(U)/hello_libc
	@mkdir -p build/disk
	python3 tools/mkext2-test.py --block-size 1024 --exec $(U)/hello_libc $@
build/disk/t4k.img: tools/mkext2-test.py $(U)/hello_libc
	@mkdir -p build/disk
	python3 tools/mkext2-test.py --block-size 4096 --exec $(U)/hello_libc $@

test-disk: kernel $(DISK_IMAGES)
	@for img in $(DISK_IMAGES); do \
	    ./scripts/qemu.sh $(QEMUFLAGS) -kernel $(KERNEL) -append "init=/bin/t_disk" \
	        -drive file=$$img,format=raw,if=none,id=d0,readonly=on -device virtio-blk-pci,drive=d0 \
	        > build/test-disk.log 2>&1; status=$$?; cat build/test-disk.log; \
	    if [ $$status -ne 33 ]; then echo "DISK TEST FAILED on $$img (qemu exit $$status)"; exit 1; fi; \
	done; \
	echo "--- t_mount: root on one disk, a second disk mounted with mount(2)"; \
	./scripts/qemu.sh $(QEMUFLAGS) -kernel $(KERNEL) -append "init=/bin/t_mount" \
	    -drive file=build/disk/t1k.img,format=raw,if=none,id=d0,readonly=on -device virtio-blk-pci,drive=d0 \
	    -drive file=build/disk/t4k.img,format=raw,if=none,id=d1,readonly=on -device virtio-blk-pci,drive=d1 \
	    > build/test-mount.log 2>&1; status=$$?; cat build/test-mount.log; \
	if [ $$status -ne 33 ] || grep -q "FAILED" build/test-mount.log; then echo "MOUNT TEST FAILED (qemu exit $$status)"; exit 1; fi; \
	echo "DISK TEST PASSED"

# NVMe driver on QEMU's controller (many option sets) and against the software controller model; see tools/nvme-test.py.
test-nvme: kernel
	python3 tools/nvme-test.py $(NVME_CASES)

user-check: user build/rootfs.stamp
	POMELO_BIN=$(abspath $(U)) $(U)/init --host
	@for t in hello_dyn t_dl t_thread $(HOST_PROG); do \
	    POMELO_BIN=$(abspath $(U)) $(STAGED_LD) $(ROOTFS)/bin/$$t </dev/null >/dev/null 2>&1 \
	        || { echo "user-check: $$t FAILED with the staged ld.so/libraries"; exit 1; }; \
	done; echo "user-check: dynamic tests also pass through the staged ld.so + libraries"

clean:
	$(CARGO) clean
	rm -rf build

# PomeloFS tools that run inside Pomelo (static, stripped).  Skipped quietly when
# ../pomelofs is missing or does not build.
PFS_STATIC := ../pomelofs/target-static/x86_64-unknown-linux-gnu/release
pfs-tools:
	@test -d ../pomelofs || exit 0; \
	 ( cd ../pomelofs && RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=static" \
	   cargo build --release --target x86_64-unknown-linux-gnu --target-dir target-static --bin mkfs-pomelofs ) >/dev/null 2>&1 \
	 && mkdir -p $(U) && strip -o build/mkfs.pomelofs.new $(PFS_STATIC)/mkfs-pomelofs \
	 && { cmp -s build/mkfs.pomelofs.new $(U)/mkfs.pomelofs || cp build/mkfs.pomelofs.new $(U)/mkfs.pomelofs; } \
	 || echo "pfs-tools: mkfs.pomelofs not built (skipped)"
.PHONY: pfs-tools

# PomeloFS in the kernel (needs ../pomelofs built: cargo build --release there).
test-pfs: kernel
	python3 tools/pfs-test.py all

# User-space driver host: the Linux e1000 driver in a confined process (needs QEMU's intel-iommu).
.PHONY: test-drvhost test-wifi
test-drvhost: kernel
	python3 tools/drvhost-test.py all

# Wi-Fi: generic netlink relay, AF_PACKET, the real cfg80211/nl80211/mac80211 in the driver host on simulated
# radios, unmodified iw / wpa_supplicant / hostapd (build/wifi.img: Ubuntu debs, no root).
test-wifi: kernel
	-@sh tools/build-wifi-disk.sh >/dev/null
	python3 tools/wifi-test.py all

# PCIe bridge for real Wi-Fi chip drivers (BAR slices around the MSI-X table, MSI-X, 64-bit DMA, config policy, FLR, D3hot,
# hot-unplug, firmware path, Linux-API PCI shim of the Wi-Fi host).  QEMU has no Wi-Fi chip: the stand-in is its emulated
# NVMe controller.  This proves the bridge, NOT a chip driver.
.PHONY: test-wifi-bridge
test-wifi-bridge: kernel
	python3 tools/wifibridge-test.py all

# Software RAID (md): arrays written by an independent Python model, checked against
# `mdadm --examine`, assembled and written by the kernel, then re-checked on the host.
.PHONY: test-raid
test-raid: kernel
	python3 tools/raid-test.py all

# Partition tables (MBR/GPT): host crate tests (incl. fuzzing), sfdisk/sgdisk cross-check, guest mounts.
.PHONY: test-parts
test-parts: kernel
	cd ../partparse && $(CARGO) test --release
	python3 tools/parts-test.py all

# exFAT (read/write), NTFS and Btrfs (read-only) and the probing layer (mount without -t): oracles are exfatprogs,
# ntfs-3g's tools, blkid and independent Python models; includes hostile-image fuzzing.
.PHONY: test-fs2
test-fs2: kernel
	cd ../ntfs-ro && $(CARGO) test --release
	cd ../btrfs-ro && FUZZ_ITERS=2000 $(CARGO) test --release
	python3 tools/exfat-test.py all
	python3 tools/ntfs-test.py all
	python3 tools/btrfs-test.py all
	python3 tools/probe-test.py

# USB stack (xHCI, HID/evdev, mass storage, serial, usbfs): QEMU with USB devices, events
# injected through the monitor.  Also: POMELO_ACCEL=kvm make test-usb
.PHONY: test-usb
test-usb: kernel
	python3 tools/usb-test.py

# Second batch of USB classes: host-side unit tests of the protocol modules (descriptor and payload
# fuzzing included), then QEMU runs (CDC-ACM, UVC camera -> V4L2, Bluetooth HCI, USB audio; devices
# QEMU lacks are played over usb-redir by tools/usbredir.py), then the net test through USB Ethernet.
.PHONY: test-usb2
test-usb2: kernel
	cd tools/usbproto && $(CARGO) test --release --target x86_64-unknown-linux-gnu
	python3 tools/usb2-test.py
	python3 tools/net-test.py usb-net
	python3 tools/net-test.py usb-net-ecm

# IPv6 (see DELIVERY.md of the IPv6 work): loopback, dual stack, router-advertisement autoconfiguration, ND and TCP/UDP over SLIRP's IPv6 (ipv6=on),
# and BusyBox ip -6 / ping -6 / nc / wget; then injected router advertisements (lifetimes, RDNSS, ignored prefixes).
.PHONY: test-net6
test-net6: kernel user
	python3 tools/net6-test.py
	python3 tools/net6-ra-test.py

# Bluetooth: host-side unit tests of the pure protocol modules (vendor firmware flows against software models,
# parsers fuzzed, real linux-firmware files parsed if the host has them), then QEMU runs of the guest kernel against
# software controller models played over usb-redir (tools/btmodel.py): Intel and Realtek firmware download incl. every
# error path, SCO, USER/MONITOR channels, MGMT, L2CAP.  MODELS written from public documentation, NOT real silicon.
.PHONY: test-bt
test-bt: kernel
	cd tools/usbproto && $(CARGO) test --release --target x86_64-unknown-linux-gnu --test btvendor --test btstack --test hci
	python3 tools/bt-test.py
	python3 tools/usb2-test.py bt

# Network cards: the end-to-end net test for each emulated NIC, then the stress test
# (TX flood, injected garbage, two NICs at once).  Stress takes ~15 s per run (KVM).
.PHONY: test-nic
test-nic: kernel
	for nic in e1000 e1000-82545em e1000-82544gc e1000e rtl8139; do python3 tools/net-test.py $$nic || exit 1; done
	for nics in "e1000" "e1000e" "rtl8139" "e1000 rtl8139" "e1000e rtl8139"; do python3 tools/nic-stress.py $$nics || exit 1; done

# --- UEFI boot ---------------------------------------------------------------
# The loader (uefi/) is a separate no_std crate built for x86_64-unknown-uefi.  That target ships
# without a precompiled `core`, so it is built with -Zbuild-std; RUSTC_BOOTSTRAP=1 allows that on a
# stable toolchain (needs rust-src, and network access the first time for core's own dependencies).
UEFI_EFI := uefi/target/x86_64-unknown-uefi/release/pomelo-efi.efi
ESP_IMG  := build/esp.img
# ESP_CMDLINE=...: the kernel command line stored on the ESP as \EFI\pomelo\cmdline.txt
ESP_CMDLINE ?= pomelo.splash=0
.PHONY: uefi-loader esp test-uefi
uefi-loader: $(UEFI_EFI)
$(UEFI_EFI): $(wildcard uefi/src/*.rs) uefi/Cargo.toml src/arch/handoff.rs src/arch/splash_draw.rs src/arch/splash_font.rs
	cd uefi && RUSTC_BOOTSTRAP=1 $(CARGO) build --release --target x86_64-unknown-uefi \
	    -Zbuild-std=core,compiler_builtins -Zbuild-std-features=compiler-builtins-mem

# A GPT disk image with a FAT32 EFI System Partition: \EFI\BOOT\BOOTX64.EFI + the kernel ELF.
# Boot it from any disk type; see tools/uefi-test.py for the QEMU/OVMF command lines.
esp: kernel $(UEFI_EFI) tools/mkesp.py
	$(PYTHON) tools/mkesp.py --loader $(UEFI_EFI) --kernel $(KERNEL) $(if $(ESP_CMDLINE),--cmdline "$(ESP_CMDLINE)") $(ESP_IMG)

test-uefi: esp
	python3 tools/uefi-test.py

# --- Secure Boot (docs/secure-boot.md) ---------------------------------------
# SB_KEYDIR holds the USER's keys (tools/secureboot-keys.py); nothing from it is committed or embedded
# except the kernel-signing PUBLIC key, which is compiled into the loader.  The keyed loader builds in
# its own target dir so the unsigned/unkeyed loader above stays untouched.
SB_KEYDIR ?= $(HOME)/.pomelo-secureboot
SB_MODE   ?= own
UEFI_EFI_SB := uefi/target/sb/x86_64-unknown-uefi/release/pomelo-efi.efi
ESP_SB_IMG  := build/esp-secure.img
.PHONY: sb-tools sb-keys uefi-loader-sb esp-secure test-secureboot test-secboot-crypto
sb-tools:
	sh tools/secureboot-tools.sh
sb-keys:
	python3 tools/secureboot-keys.py --dir $(SB_KEYDIR)
uefi-loader-sb: sb-keys
	cd uefi && POMELO_KERNEL_KEY_HEX=$$(cat $(SB_KEYDIR)/kernel-key.hex) RUSTC_BOOTSTRAP=1 $(CARGO) build --release \
	    --target x86_64-unknown-uefi --target-dir target/sb -Zbuild-std=core,compiler_builtins -Zbuild-std-features=compiler-builtins-mem
# SB_MODE=own: db key enrolled in the firmware; SB_MODE=shim: Microsoft-signed shim + MOK enrolment.
esp-secure: kernel uefi-loader-sb
	$(PYTHON) tools/mkesp.py --secure-boot $(SB_MODE) --keydir $(SB_KEYDIR) $(if $(SB_ENROLL),--enroll) \
	    --loader $(UEFI_EFI_SB) --kernel $(KERNEL) $(if $(ESP_CMDLINE),--cmdline "$(ESP_CMDLINE)") $(ESP_SB_IMG)
test-secboot-crypto:
	python3 tools/test-secboot-crypto.py
test-secureboot: kernel sb-tools test-secboot-crypto
	python3 tools/secureboot-test.py

# Network drivers beyond virtio-net: the igb/igc/RTL8125 ring logic against the register
# models (boot-time self-test), end-to-end TCP/UDP through QEMU's igb and vmxnet3, and a
# flood + hostile-frame test.  igc and r8169 have no emulator: see DELIVERY.md.
.PHONY: test-nic2 test-nic3 test-sd
test-nic2: kernel user
	python3 tools/nic2-test.py

# Realtek RTL8168 family (no emulator): register-model self-test + firmware loading from a root disk.
test-nic3: kernel user
	python3 tools/nic3-test.py

# SD host controller (SDHCI) and SD cards: FAT file systems and random raw I/O on an emulated card.
test-sd: kernel user
	python3 tools/sd-test.py all

# --- installer / installed system -------------------------------------------------
# install-image: a GPT disk image (ESP + ext4 root unpacked from the Pomelo .debs, see
# tools/pomelo-install.py) booting through MODE=boot's minimal initramfs.  Builds a MODE=boot kernel;
# the next `make test` switches the embedded initramfs back (mode.stamp).
INSTALL_IMG := build/pomelo-install.img
.PHONY: install-image test-install
install-image: $(UEFI_EFI) $(U)/pinit
	$(MAKE) MODE=boot kernel
	cp $(KERNEL) build/pomelo-boot.elf
	$(PYTHON) tools/pomelo-install.py --image $(INSTALL_IMG) --root-password pomelo --with-tests $(INSTALL_FLAGS)

test-install: install-image
	$(PYTHON) tools/install-test.py

# PS/2 keyboard + mouse as evdev devices (user/t_ps2.c driven through the QEMU monitor).
.PHONY: test-ps2
test-ps2: kernel
	python3 tools/ps2-test.py

# --- graphical desktop on the installed system ------------------------------------------------
# desktop-debs: the desktop packages (tools/desktop/build-desktop-debs.py, from the prebuilt results of
# pomelo-desktop-build and tools/desktop/build-apps.sh) into $(DESKTOP_DEBS); desktop-image: install image
# with the base system from $(DEBS) plus the desktop; boots straight into the desktop (desktop=autologin).
DESKTOP_DEBS ?= $(KROOT)/pomelo-os-debs-desktop
DESKTOP_IMG  := build/pomelo-desktop.img
DESKTOP_MODE ?= autologin
.PHONY: desktop-debs desktop-image test-desktop
desktop-debs: $(U)/pomelo-desktop-session $(U)/pomelo-udevd
	$(PYTHON) tools/desktop/build-desktop-debs.py --out $(DESKTOP_DEBS)

desktop-image: $(UEFI_EFI) $(U)/pinit desktop-debs
	$(MAKE) MODE=boot kernel
	cp $(KERNEL) build/pomelo-boot.elf
	$(PYTHON) tools/pomelo-install.py --image $(DESKTOP_IMG) --root-password pomelo --set desktop --desktop $(DESKTOP_MODE) \
		--debs $(DEBS) --debs $(DESKTOP_DEBS) $(INSTALL_FLAGS)

test-desktop: desktop-image
	$(PYTHON) tools/desktop-test.py

# SMP test / soak / benchmark harness that works against any kernel build (see tools/smpx-test.py):
#   make test-smpx                      quick suite at -smp 1, 2 and 4
#   make test-smpx SMPX_ARGS="soak --smp 4 --secs 300 --accel kvm"
.PHONY: test-smpx
SMPX_ARGS ?= quick
test-smpx: kernel
	python3 tools/smpx-test.py $(SMPX_ARGS)

# PCIe: ECAM facts, MSI-X, native hot-plug cycles, AER injection (tools/pcie-test.py)
.PHONY: test-pcie
test-pcie: kernel
	python3 tools/pcie-test.py facts msix hotplug aer

# --- legacy BIOS boot ----------------------------------------------------------------------------
# boot/bios/: boot sector (stage 1) + stage 2 loader, built with host gcc -m32 and binutils.  The
# test image is boot sector + stage 2 + the kernel ELF as raw sectors (tools/mkbios.py); see
# docs/bios-boot.md.  tools/bios-test.py boots it under SeaBIOS (QEMU's default firmware).
BIOS_OUT := build/bios
.PHONY: bios-loader bios-test-image test-bios
bios-loader: $(BIOS_OUT)/stage2.bin
$(BIOS_OUT)/stage2.bin: boot/bios/mbr.S boot/bios/stage2.S boot/bios/stage2.c boot/bios/handoff.h boot/bios/stage2.ld boot/bios/build.sh
	sh boot/bios/build.sh $(BIOS_OUT)

bios-test-image: kernel bios-loader tools/mkbios.py
	$(PYTHON) tools/mkbios.py --kernel $(KERNEL) $(BIOS_OUT)/test.img

test-bios: bios-test-image
	$(PYTHON) tools/bios-test.py

# Installed system that boots through legacy BIOS as well as UEFI (one image, both ways): the installer
# adds a BIOS boot partition (stage 2 + a kernel copy) and boot code in the protective MBR.
INSTALL_BIOS_IMG := build/pomelo-install-bios.img
.PHONY: install-image-bios test-install-bios
install-image-bios: $(UEFI_EFI) $(U)/pinit bios-loader
	$(MAKE) MODE=boot kernel
	cp $(KERNEL) build/pomelo-boot.elf
	$(PYTHON) tools/pomelo-install.py --bios --image $(INSTALL_BIOS_IMG) --root-password pomelo --with-tests $(INSTALL_FLAGS)

test-install-bios: install-image-bios
	INSTALL_FIRMWARE=bios $(PYTHON) tools/install-test.py

# AMD IOMMU (AMD-Vi) on QEMU's amd-iommu: block devices, bridge aliases, options, withheld mappings, driver host.
.PHONY: test-amdvi
test-amdvi: kernel
	python3 tools/amdvi-test.py all

# --- aarch64 port, phase 1: minimal boot on QEMU `virt` (docs/arm64.md) -------
# A separate crate (arm64/) beside the x86_64 kernel; nothing above depends on it.  Needs
# `rustup target add aarch64-unknown-none-softfloat` and qemu-system-aarch64 (scripts/qemu-aarch64.sh).
# No cross GCC/binutils: the assembly is global_asm!, the linker is rust-lld, the ELF is turned
# into the Linux arm64 Image QEMU's loader takes by tools/arm64-mkimage.py.
ARM64_ELF   := arm64/target/aarch64-unknown-none-softfloat/release/pomelo-arm64
ARM64_IMAGE := build/arm64/Image
ARM64_GIC   ?= 3
ARM64_FUZZ_ITERATIONS ?= 300000
RUST_HOST    = $(shell $(dir $(CARGO))rustc -vV | sed -n 's/^host: //p')
.PHONY: arm64-kernel test-arm64 run-arm64 fuzz-arm64-fdt clean-arm64
arm64-kernel:
	cd arm64 && $(CARGO) build --release
	@mkdir -p build/arm64
	$(PYTHON) tools/arm64-mkimage.py $(ARM64_ELF) $(ARM64_IMAGE)

# GICv2/GICv3 x 1/4 CPUs x 128 MiB/2 GiB, entry at EL2, bootargs, PSCI reset, a device tree without console.
test-arm64: arm64-kernel
	$(PYTHON) tools/arm64-test.py --image $(ARM64_IMAGE)

# One boot with the output on the terminal: make run-arm64 SMP=4 MEM=1G ARM64_GIC=2 QEMU_EXTRA='-append ...'
run-arm64: arm64-kernel
	./scripts/qemu-aarch64.sh -machine virt,gic-version=$(ARM64_GIC) -cpu cortex-a72 -smp $(SMP) -m $(MEM) \
	    -nodefaults -display none -serial stdio -no-reboot -kernel $(ARM64_IMAGE) $(QEMU_EXTRA)

# The device tree parser on the host: QEMU's own virt device trees as seeds, mutated.
fuzz-arm64-fdt:
	@mkdir -p build/arm64/dtb
	./scripts/qemu-aarch64.sh -machine virt,gic-version=2,dumpdtb=build/arm64/dtb/virt-gic2.dtb -cpu cortex-a72 -smp 1 -m 128M -display none
	./scripts/qemu-aarch64.sh -machine virt,gic-version=3,dumpdtb=build/arm64/dtb/virt-gic3-smp4.dtb -cpu cortex-a72 -smp 4 -m 2G -display none
	./scripts/qemu-aarch64.sh -machine virt,gic-version=3,virtualization=on,secure=on,dumpdtb=build/arm64/dtb/virt-el3.dtb -cpu max -smp 8 -m 4G -display none
	cd arm64/fuzz && $(CARGO) build --release --target $(RUST_HOST)
	arm64/fuzz/target/$(RUST_HOST)/release/pomelo-arm64-fdt-fuzz --iterations $(ARM64_FUZZ_ITERATIONS) build/arm64/dtb/*.dtb

clean-arm64:
	cd arm64 && $(CARGO) clean
	cd arm64/fuzz && $(CARGO) clean
	rm -rf build/arm64

# Hardware virtualisation (docs/virtualization.md): host-side unit tests, then t_kvm in QEMU with the SVM flag
# (needs KVM with nested virtualisation on an AMD host, or QEMU's software SVM: tools/kvm-test.py picks).
.PHONY: test-kvm test-virt-host
test-virt-host:
	cd tools/virt-host && . $(HOME)/.cargo/env && cargo test --offline --release --target x86_64-unknown-linux-gnu 2>&1 | grep -E "^test |test result|error|panicked"
test-kvm: kernel test-virt-host
	python3 tools/kvm-test.py all

# --- hardware diagnostics image (docs/hwdiag.md) ------------------------------------------------------------------
# MODE=diag: the initramfs is only /init = hwreport (read-only report of CPU, PCI, disks, log).  `make hwdiag` builds
# a bootable GPT+ESP image for a USB stick: loader, kernel, and the command line below.  blk.ro=1 makes every disk
# refuse writes; iommu=off keeps the first run away from VT-d/AMD-Vi, which real firmware tables may upset.
HWDIAG_IMG     := build/pomelo-hwdiag.img
HWDIAG_CMDLINE ?= blk.ro=1 iommu=off
.PHONY: diag-rootfs hwdiag test-hwdiag
$(U)/hwreport: user/hwreport.c | $(U)
	$(CC) $(LIBC_CFLAGS) -fno-pie -no-pie -o $@ $<
diag-rootfs: $(U)/hwreport
	rm -rf $(ROOTFS)
	mkdir -p $(ROOTFS)/bin $(ROOTFS)/etc $(ROOTFS)/tmp $(ROOTFS)/dev $(ROOTFS)/proc $(ROOTFS)/sys $(ROOTFS)/run
	cp $(U)/hwreport $(ROOTFS)/init
	cp $(U)/hwreport $(ROOTFS)/bin/hwreport
	printf 'root:x:0:0:root:/:/bin/sh\n' > $(ROOTFS)/etc/passwd
hwdiag: $(UEFI_EFI) $(U)/hwreport
	$(MAKE) MODE=diag kernel
	cp $(KERNEL) build/pomelo-hwdiag.elf
	$(PYTHON) tools/mkesp.py --loader $(UEFI_EFI) --kernel build/pomelo-hwdiag.elf --cmdline "$(HWDIAG_CMDLINE)" $(HWDIAG_IMG)
	@ls -l $(HWDIAG_IMG)
test-hwdiag:
	$(MAKE) MODE=diag kernel
	python3 tools/hwdiag-test.py

# Local CPU LLM inference benchmark, Pomelo vs Linux (docs/ai-bench.md); not part of `make test`.
ai-bench:
	python3 tools/ai-bench.py $(AIARGS)
.PHONY: ai-bench

# AI service (llama-server shared by many programs) on Pomelo vs Linux: docs/ai-service.md.  Not part of `make test`.
# Needs `make kernel`, network once (llama.cpp build), ../ai-cache/models (or AI_CACHE=...).  Run under sg kvm with POMELO_ACCEL=kvm.
ai-svc-bench:
	tools/ai/svc-build.sh
	mkdir -p build/ai/bin
	cc -O2 -static -pthread -o build/ai/bin/svc-client tools/ai/svc-client.c
	cc -O2 -static -o build/ai/bin/svc-wrap tools/ai/svc-wrap.c
	cc -O2 -static -o build/ai/bin/sec-audit tools/ai/sec-audit.c
	cc -O2 -static -pthread -o build/ai/bin/svc-repro-accept tools/ai/svc-repro-accept.c
	cc -O2 -static -pthread -o build/ai/bin/svc-repro-idle tools/ai/svc-repro-idle.c
	cc -O2 -static -pthread -o build/ai/bin/svc-repro-aff tools/ai/svc-repro-aff.c
	tools/ai/svc-mkdisk.sh
	tools/ai/svc-bench.sh $(SVCREPS) $(SVCGROUPS)
.PHONY: ai-svc-bench

# AI service hardening (docs/ai-security.md): the launcher/guard, the probes, the disk image, then the security tests in Pomelo guests at SMP=1 and SMP=4.
# Needs build/ai/bin/{avx2,avx512}/llama-server (make ai-svc-bench builds them) and ../ai-cache/models.  Run under sg kvm.
ai-sec-build:
	mkdir -p build/ai/bin
	tools/ai/aisvc/build.sh build/ai/bin/aisvc
	cc -O2 -static -o build/ai/bin/sec-audit tools/ai/sec-audit.c
	cc -O2 -static -pthread -o build/ai/bin/sec-probe tools/ai/sec-probe.c
	cc -O2 -static -o build/ai/bin/sec-http tools/ai/sec-http.c
	cc -O2 -static -o build/ai/bin/sec-oom tools/ai/sec-oom.c
	cc -O2 -static -o build/ai/bin/gguf-mutate tools/ai/gguf-mutate.c
	cc -std=gnu11 -O2 -static -fno-pie -no-pie -o build/ai/bin/t_aisec user/t_aisec.c
	cc -O2 -static -pthread -o build/ai/bin/svc-client tools/ai/svc-client.c
	tools/ai/svc-mkdisk.sh
test-ai-sec: kernel ai-sec-build
	python3 tools/ai/sec-run.py
# before/after cost of each protection (cold start, warm restart, TTFT, tokens/s; medians): docs/ai-security.md
ai-sec-bench: ai-sec-build
	python3 tools/ai/sec-bench.py $(SECBENCHARGS)
.PHONY: ai-sec-build test-ai-sec ai-sec-bench

# Windows GUI tests that need the desktop image and KVM (tools/wingui-test.sh): Scintilla-style GDI, WS_CLIPSIBLINGS + WM_PRINT back buffers,
# Notepad++'s tab bar / status bar, the drive list a file manager shows.
.PHONY: test-wingui
test-wingui: kernel
	tools/wingui-test.sh

# Background prefetch (posix_fadvise WILLNEED / readahead) and the direct page-cache fills on ext2 and ext4 disks, 1 and 4 CPUs.
.PHONY: test-prefetch
test-prefetch: kernel
	python3 tools/prefetch-test.py
