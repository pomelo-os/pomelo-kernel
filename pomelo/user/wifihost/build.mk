# SPDX-License-Identifier: GPL-2.0
# Build of the Wi-Fi driver host: unmodified Linux cfg80211 / mac80211 / mac80211_hwsim sources
# (read from LINUX_SRC) + our kernel services (ksvc_*.c), compiled against the real Linux headers
# of the kernel's arch/um flavour, and the libc side (hl_*.c).
WH   := user/wifihost
WB   := build/wifi
WGEN := $(WB)/gen
WIFI_CFLAGS := -nostdinc -isystem $(shell $(CC) -print-file-name=include) \
  -I$(LINUX_SRC)/arch/um/include -I$(LINUX_SRC)/arch/um/include/shared -I$(LINUX_SRC)/arch/um/include/shared/skas \
  -I$(LINUX_SRC)/arch/x86/um -I$(LINUX_SRC)/arch/x86/um/shared -I$(WGEN)/arch/um/include/generated \
  -I$(LINUX_SRC)/arch/x86/include -I$(WGEN)/arch/x86/include/generated -I$(LINUX_SRC)/include -I$(WGEN)/include \
  -I$(LINUX_SRC)/arch/um/include/uapi -I$(LINUX_SRC)/arch/x86/include/uapi -I$(WGEN)/arch/x86/include/generated/uapi \
  -I$(WGEN)/arch/um/include/generated/uapi -I$(LINUX_SRC)/include/uapi -I$(WGEN)/include/generated/uapi \
  -include $(LINUX_SRC)/include/linux/compiler-version.h -include $(LINUX_SRC)/include/linux/kconfig.h \
  -include $(LINUX_SRC)/include/linux/compiler_types.h -D__KERNEL__ -D__arch_um__ \
  -std=gnu11 -fshort-wchar -fno-strict-aliasing -fno-common -fwrapv -fms-extensions -fno-delete-null-pointer-checks \
  -O2 -fno-pic -fno-pie -fno-stack-protector -fno-omit-frame-pointer -fcf-protection=none -Wno-address-of-packed-member -w \
  -Dsnprintf=kernel_snprintf -Dvsnprintf=kernel_vsnprintf -Dsprintf=kernel_sprintf -Dvsprintf=kernel_vsprintf \
  -Dsscanf=kernel_sscanf -Dvsscanf=kernel_vsscanf -Dscnprintf=kernel_scnprintf -Dvscnprintf=kernel_vscnprintf \
  -DKBUILD_MODFILE='"drvhost"' -DKBUILD_BASENAME='"drvhost"'
CFG_SRCS := core sysfs radiotap util reg scan nl80211 mlme ibss sme chan ethtool mesh ap trace ocb michael-mic pmsr
MAC_SRCS := $(filter-out debugfs% led,$(basename $(notdir $(wildcard $(LINUX_SRC)/net/mac80211/*.c))))
HWSIM_SRCS := mac80211_hwsim_main mac80211_hwsim_nan
LIB_SRCS := lib/idr.c lib/radix-tree.c lib/xarray.c lib/rhashtable.c lib/nlattr.c lib/find_bit.c lib/hweight.c lib/ctype.c \
  lib/rbtree.c lib/bitmap.c lib/sort.c lib/vsprintf.c lib/kstrtox.c lib/hexdump.c lib/refcount.c lib/list_sort.c \
  lib/crypto/aes.c lib/crypto/arc4.c lib/crypto/utils.c lib/crypto/memneq.c lib/crypto/gf128hash.c lib/crypto/gf128mul.c lib/siphash.c lib/ratelimit.c \
  net/core/tso.c lib/zstd/zstd_decompress_module.c lib/xxhash.c lib/zstd/zstd_common_module.c lib/zstd/decompress/huf_decompress.c lib/zstd/decompress/zstd_ddict.c lib/zstd/decompress/zstd_decompress.c lib/zstd/decompress/zstd_decompress_block.c lib/zstd/common/entropy_common.c lib/zstd/common/error_private.c lib/zstd/common/fse_decompress.c lib/zstd/common/zstd_common.c lib/math/gcd.c lib/math/int_pow.c lib/math/div64.c lib/math/reciprocal_div.c lib/cmdline.c lib/uuid.c lib/bitmap-str.c lib/errseq.c lib/string_helpers.c
KSVC_SRCS := ksvc_core ksvc_net ksvc_genl ksvc_dev ksvc_crypto ksvc_misc ksvc_boot ksvc_pci brdrv
WIFI_OBJS := $(addprefix $(WB)/cfg_,$(addsuffix .o,$(CFG_SRCS))) $(addprefix $(WB)/mac_,$(addsuffix .o,$(MAC_SRCS))) \
  $(addprefix $(WB)/hwsim_,$(addsuffix .o,$(HWSIM_SRCS))) $(addprefix $(WB)/lib_,$(addsuffix .o,$(subst /,_,$(basename $(LIB_SRCS))))) \
  $(addprefix $(WB)/,$(addsuffix .o,$(KSVC_SRCS)))
HL_OBJS := $(WB)/hl_main.o $(WB)/hl_sched.o $(WB)/hl_np.o $(WB)/hl_pci.o $(WB)/pcibridge.o

$(WB)/.gen.stamp: tools/lxenv.py tools/lxconfig.txt $(if $(filter build/%,$(LINUX_SRC)),build/linux-7.3.5/COPYING)
	mkdir -p $(WB)
	$(PYTHON) tools/lxenv.py $(LINUX_SRC) $(WGEN)
	mkdir -p $(WGEN)/include/generated
	printf '#define RQ_nr_pinned 0\n' > $(WGEN)/include/generated/rq-offsets.h
	printf '#define WARN_trap 1\n' > $(WGEN)/include/generated/asm-offsets.h
	$(PYTHON) tools/lxenv.py --user-constants $(WGEN)
	touch $@

$(WB)/cfg_%.o: $(LINUX_SRC)/net/wireless/%.c $(WB)/.gen.stamp
	$(CC) -c $(WIFI_CFLAGS) -DMODULE -DKBUILD_MODNAME='"cfg80211"' -Dinit_module=cfg80211_mod_init -Dcleanup_module=cfg80211_mod_exit -I$(LINUX_SRC)/net/wireless -o $@ $<
$(WB)/mac_%.o: $(LINUX_SRC)/net/mac80211/%.c $(WB)/.gen.stamp
	$(CC) -c $(WIFI_CFLAGS) -DMODULE -DKBUILD_MODNAME='"mac80211"' -Dinit_module=mac80211_mod_init -Dcleanup_module=mac80211_mod_exit -I$(LINUX_SRC)/net/mac80211 -o $@ $<
$(WB)/hwsim_%.o: $(LINUX_SRC)/drivers/net/wireless/virtual/%.c $(WB)/.gen.stamp
	$(CC) -c $(WIFI_CFLAGS) -DMODULE -DKBUILD_MODNAME='"mac80211_hwsim"' -Dinit_module=hwsim_mod_init -Dcleanup_module=hwsim_mod_exit -I$(LINUX_SRC)/drivers/net/wireless/virtual -o $@ $<
define LIBRULE
$(WB)/lib_$(subst /,_,$(basename $(1))).o: $(LINUX_SRC)/$(1) $(WB)/.gen.stamp
	$(CC) -c $(WIFI_CFLAGS) -DKBUILD_MODNAME='"lib"' -o $$@ $$<
endef
$(foreach f,$(LIB_SRCS),$(eval $(call LIBRULE,$(f))))
$(WB)/ksvc_%.o: $(WH)/ksvc_%.c $(WH)/hl.h $(WH)/ksvc.h $(WB)/.gen.stamp
	$(CC) -c $(WIFI_CFLAGS) -DKBUILD_MODNAME='"wifihost"' -I$(WH) -o $@ $<
$(WB)/brdrv.o: $(WH)/brdrv.c $(WH)/hl.h $(WH)/ksvc.h $(WB)/.gen.stamp
	$(CC) -c $(WIFI_CFLAGS) -DKBUILD_MODNAME='"brdrv"' -I$(WH) -o $@ $<
$(WB)/hl_%.o: $(WH)/hl_%.c $(WH)/hl.h $(DH)/netproxy_abi.h $(DH)/devhost_abi.h
	mkdir -p $(WB)
	$(CC) -c -std=gnu11 -O2 -Wall -Wno-unused -fno-pie -I$(WH) -o $@ $<
$(WB)/pcibridge.o: $(DH)/pcibridge.c $(DH)/pcibridge.h $(DH)/devhost_abi.h
	mkdir -p $(WB)
	$(CC) -c -std=gnu11 -O2 -Wall -Wno-unused -fno-pie -o $@ $<
$(U)/wifihost: $(WIFI_OBJS) $(HL_OBJS) | $(U)
	$(CC) -static -no-pie -rdynamic -o $@ $^ -Wl,--allow-multiple-definition

# Native (ordinary Linux) smoke-test build: the same host with a mock of the Pomelo kernel side.
$(WB)/native/wifihost: $(WIFI_OBJS) $(WB)/hl_main.o $(WB)/hl_sched.o $(WB)/hl_np_mock.o $(WB)/hl_pci.o $(WB)/pcibridge.o
	$(CC) -no-pie -rdynamic -o $@ $^ -Wl,--allow-multiple-definition
$(WB)/hl_np_mock.o: $(WH)/hl_np_mock.c $(WH)/hl.h
	$(CC) -c -std=gnu11 -O1 -g -Wall -Wno-unused -fno-pie -I$(WH) -o $@ $<

# ---- Real chip driver feasibility: Intel iwlwifi (core + PCIe transport + firmware helpers + MVM op mode) compiled UNMODIFIED
# against the same headers and the PCI/DMA/IRQ shim (ksvc_pci.c).  `make wifi-iwl-report` compiles it, links what can be linked
# and lists every symbol that still has no implementation.  NOT loaded: there is no iwlwifi hardware in QEMU.
IWL      := $(LINUX_SRC)/drivers/net/wireless/intel/iwlwifi
IWLB     := $(WB)/iwl
IWL_CORE := iwl-io iwl-drv iwl-debug iwl-nvm-utils iwl-utils iwl-phy-db iwl-nvm-parse iwl-dbg-tlv iwl-trans \
  pcie/ctxt-info pcie/ctxt-info-v2 pcie/drv pcie/utils pcie/gen1_2/rx pcie/gen1_2/tx pcie/gen1_2/trans pcie/gen1_2/trans-gen2 pcie/gen1_2/tx-gen2 \
  cfg/7000 cfg/8000 cfg/9000 cfg/22000 cfg/ax210 cfg/bz cfg/sc cfg/rf-jf cfg/rf-hr cfg/rf-gf \
  fw/img fw/notif-wait fw/rs fw/dbg fw/dbg-old fw/pnvm fw/dump fw/regulatory fw/paging fw/smem fw/init
IWL_MVM  := fw mac80211 nvm ops phy-ctxt mac-ctxt utils rx rxmq tx binding quota sta sf scan time-event rs rs-fw power coex tt offloading tdls \
  ftm-responder ftm-initiator rfi mld-key mld-mac link mld-sta mld-mac80211 ptp time-sync
IWL_CFLAGS := $(WIFI_CFLAGS) -DCONFIG_IWLWIFI=1 -DCONFIG_IWLMVM=1 -DKBUILD_MODNAME='"iwlwifi"' -I$(IWL) -I$(IWL)/mvm -I$(IWL)/fw -I$(IWL)/pcie
IWL_OBJS := $(addprefix $(IWLB)/c_,$(addsuffix .o,$(subst /,_,$(IWL_CORE)))) $(addprefix $(IWLB)/m_,$(addsuffix .o,$(IWL_MVM)))
$(foreach f,$(IWL_CORE),$(eval $(IWLB)/c_$(subst /,_,$(f)).o: $(IWL)/$(f).c $(WB)/.gen.stamp ; mkdir -p $(IWLB) ; $(CC) -c $(IWL_CFLAGS) -DMODULE -Dinit_module=iwlwifi_mod_init -Dcleanup_module=iwlwifi_mod_exit -I$(IWL)/$(dir $(f)) -o $$@ $$< > $$@.log 2>&1 || { cat $$@.log | head -20; exit 1; }))
$(foreach f,$(IWL_MVM),$(eval $(IWLB)/m_$(f).o: $(IWL)/mvm/$(f).c $(WB)/.gen.stamp ; mkdir -p $(IWLB) ; $(CC) -c $(IWL_CFLAGS) -DMODULE -Dinit_module=iwlmvm_mod_init -Dcleanup_module=iwlmvm_mod_exit -o $$@ $$< > $$@.log 2>&1 || { cat $$@.log | head -20; exit 1; }))
.PHONY: wifi-iwl-report
wifi-iwl-report:
	-$(MAKE) -k -j16 $(IWL_OBJS) $(WIFI_OBJS) $(HL_OBJS) 2>&1 | grep -E "error|Error" | head -40
	sh tools/wifi-iwl-report.sh

# wifihost with the unmodified iwlwifi + iwlmvm linked in (NOT run against a real chip: no hardware here).
$(U)/wifihost-iwl: $(WIFI_OBJS) $(IWL_OBJS) $(HL_OBJS) | $(U)
	$(CC) -static -no-pie -rdynamic -o $@ $^ -Wl,--allow-multiple-definition
