# AirPort_RTW89 — Linux rtw89 (RTL8852BE) for macOS
#
# Workflow (run from the repo root):
#   make fetch-firmware          # once
#   make -k compile              # compile every object, keep going on errors
#   make errors                  # group errors into build/log/compile-status.md
#   make link                    # partial-link all objects, check what is left
#                                # for the kernel (build/log/kernel-imports.md)
#   make hosttest                # run probe()/remove() and the self-test in userspace
#   make kext                    # build/out/AirPort_RTW89.kext (runs hosttest first)
#

HOST_CPUS    := $(shell sysctl -n hw.logicalcpu 2>/dev/null || echo 4)
MAKEFLAGS    += -j$(HOST_CPUS)

# Relative on purpose: make cannot cope with spaces in absolute paths.
PROJ_ROOT    := .
RTW89_SRC    := $(PROJ_ROOT)/third_party/rtw89
COMPAT_DIR   := $(PROJ_ROOT)/src/compat
COMPAT89_DIR := $(PROJ_ROOT)/src/compat_rtw89
MKSDK        := $(PROJ_ROOT)/third_party/MacKernelSDK
LINUX_INC    := $(PROJ_ROOT)/third_party/linux-include
FIRMWARE_DIR := $(PROJ_ROOT)/firmware
BUILD_DIR    := $(PROJ_ROOT)/build
SOURCE_COMMIT ?= $(shell git rev-parse --short HEAD)

SDK          := $(shell xcrun --show-sdk-path 2>/dev/null)
ARCH         := -arch x86_64
MINOS        := -mmacosx-version-min=13.0
CC           := xcrun clang
CXX          := xcrun clang++

# Optimise like the Linux build this code is written for: -O0 frames are far
# larger and the kernel stack is 16 KB. The -f flags are the dialect Linux
# compiles drivers in (type punning, wrapping arithmetic, no "this pointer was
# dereferenced, so it cannot be NULL" deductions).
KEXT_FLAGS   := -fno-exceptions -fno-stack-protector -mkernel \
                -O2 -fno-strict-aliasing -fwrapv -fno-delete-null-pointer-checks \
                -fno-omit-frame-pointer -Wframe-larger-than=1024 \
                -MMD -MP \
                $(ARCH) $(MINOS) \
                -isysroot $(SDK) \
                -I$(MKSDK)/Headers \
                -I$(SDK)/System/Library/Frameworks/Kernel.framework/Headers

# rtw89 overlay first so its linux/*.h win, then the unmodified upstream
# 802.11 headers (ieee80211, nl80211, cfg80211, mac80211), then the inherited
# rtw88 shims for everything below them.
COMPAT_FLAGS := -I$(COMPAT89_DIR) \
                -I$(LINUX_INC) \
                -I$(LINUX_INC)/uapi \
                -I$(COMPAT_DIR) \
                -I$(COMPAT_DIR)/linux

# Every IOLog of the driver also lands in its own log ring (src/kext/rtw89_logring.cpp,
# read with `rtw89ctl log`); the hosttest provides rtw89_iolog as printf.
LOGRING_DEF := -DIOLog=rtw89_iolog

# OWLY: experimental hardware P2P-client second VIF, never opt-in by default.
# BOTH FRONT and BACK must be rebuilt with this switch, ABI is version 5.
OWLY_BACKEND_REAL_VIF ?= 1
RTW89_AWDL_VIF_STAGE ?= $(OWLY_BACKEND_REAL_VIF)
RTW89_AWDL_VIF_REGISTER ?= 0
RTW89_AWDL_CHANCTX_ATTACH ?= 0
# On-demand shared-channel lifecycle. This is separate from the old automatic
# Core04D/04F trial. No TX, channel hopping, or Apple sync-ready claim.
OWLY_AWDL_RADIO_SCC ?= 1
# Real software PSF scheduling and aux-VIF management TX; explicit build opt-in.
OWLY_AWDL_SOFTWARE_SYNC ?= 1
OWLY_NATIVE_PEER_DATA ?= 1
# Guarded native SET120 interface preparation. Not a radio/peer success flag.
OWLY_AWDL_SERVICE_LIFECYCLE ?= 1
# Connected serving-AP beacon lease for world-added NO_IR only.
OWLY_WORLD_BEACON_HINT ?= 1
ifneq ($(filter-out 0 1,$(OWLY_WORLD_BEACON_HINT)),)
$(error OWLY_WORLD_BEACON_HINT must be 0 or 1)
endif
ifneq ($(filter-out 0 1,$(OWLY_AWDL_SERVICE_LIFECYCLE)),)
$(error OWLY_AWDL_SERVICE_LIFECYCLE must be 0 or 1)
endif
ifeq ($(OWLY_AWDL_SERVICE_LIFECYCLE),1)
ifneq ($(OWLY_AWDL_SOFTWARE_SYNC),1)
$(error Service lifecycle requires the software AWDL backend)
endif
endif
ifneq ($(filter-out 0 1,$(OWLY_AWDL_SOFTWARE_SYNC)),)
$(error OWLY_AWDL_SOFTWARE_SYNC must be 0 or 1)
endif
ifeq ($(OWLY_AWDL_SOFTWARE_SYNC),1)
ifneq ($(OWLY_AWDL_RADIO_SCC),1)
$(error Software AWDL requires guarded Radio SCC)
endif
endif
RTW89_AWDL_CHANCTX_GUARD ?= 1
# OWLY RX shadow: passive codec, never TX, 0 preserves original driver.
OWLY_AWDL_RX_SHADOW ?= 1
# Controlled social-channel OTHER_BSS receive filter (OFF by default).
OWLY_SCC_SOCIAL_RX ?= 1

# ABI6: real RX demultiplexing seam; OFF by default until Apple VIF ABI,
# packet ownership, peer authentication, and lifecycle are verified.
OWLY_ABI6_RX_DEMUX ?= 1
# ABI6 copy-safe cross-KEXT seam. OFF until native Apple P2P RX contract is
# verified. NEVER treat this as AWDL delivery: frontend fail-closes.
OWLY_ABI6_FRONT_BRIDGE ?= 1
# Gate C3: scan-time AWDL Action signature observer. No STA RX ownership or Apple RX.
OWLY_ABI6_C3_SCAN_OBSERVER ?= 1
# Experimental truthful AWDL sync status GET117 only; default OFF.
OWLY_ABI6_GET117_CONTRACT ?= 1
ifeq ($(OWLY_ABI6_C3_SCAN_OBSERVER),1)
ifneq ($(OWLY_ABI6_RX_DEMUX),1)
$(error Gate C3 requires Gate C2 RX demux)
endif
ifneq ($(OWLY_ABI6_FRONT_BRIDGE),1)
$(error Gate C3 requires Gate C2 frontend bridge)
endif
endif
ifeq ($(OWLY_ABI6_FRONT_BRIDGE),1)
ifneq ($(OWLY_ABI6_RX_DEMUX),1)
$(error ABI6 cross-KEXT bridge requires RX DEMUX=1)
endif
endif

ifneq ($(filter-out 0 1,$(OWLY_SCC_SOCIAL_RX)),)
$(error OWLY_SCC_SOCIAL_RX must be 0 or 1)
endif
ifneq ($(filter-out 0 1,$(OWLY_AWDL_RX_SHADOW)),)
$(error OWLY_AWDL_RX_SHADOW must be 0 or 1)
endif
ifneq ($(filter-out 0 1,$(OWLY_AWDL_RADIO_SCC)),)
$(error OWLY_AWDL_RADIO_SCC must be 0 or 1)
endif
ifeq ($(OWLY_AWDL_RADIO_SCC),1)
ifneq ($(OWLY_BACKEND_REAL_VIF),1)
$(error Radio SCC requires the on-demand backend VIF)
endif
ifneq ($(RTW89_AWDL_CHANCTX_GUARD),1)
$(error Radio SCC requires the existing guarded driver assignment rollback)
endif
ifneq ($(RTW89_AWDL_CHANCTX_ATTACH),0)
$(error Radio SCC must not enable the old automatic Core04D attach path)
endif
endif
ifneq ($(OWLY_BACKEND_REAL_VIF),0)
ifneq ($(RTW89_AWDL_VIF_STAGE),1)
$(error Backend VIF requires RTW89_AWDL_VIF_STAGE=1)
endif
ifneq ($(RTW89_AWDL_VIF_REGISTER),0)
$(error Backend VIF forbids automatic VIF creation)
endif
ifneq ($(RTW89_AWDL_CHANCTX_ATTACH),0)
$(error Backend VIF forbids chanctx attach)
endif
endif

DRIVER_CFLAGS := \
    $(KEXT_FLAGS) $(COMPAT_FLAGS) $(LOGRING_DEF) \
    -include $(COMPAT89_DIR)/rtw89_compat.h \
    -I$(RTW89_SRC) \
    -std=gnu11 \
    -DRTW89_MACOS=1 -DRTW88_MACOS=1 -D__KERNEL__ \
    -DOWLY_BACKEND_REAL_VIF=$(OWLY_BACKEND_REAL_VIF) \
    -DRTW89_AWDL_VIF_STAGE=$(RTW89_AWDL_VIF_STAGE) \
    -DRTW89_AWDL_VIF_REGISTER=$(RTW89_AWDL_VIF_REGISTER) \
    -DRTW89_AWDL_CHANCTX_ATTACH=$(RTW89_AWDL_CHANCTX_ATTACH) \
    -DOWLY_AWDL_RADIO_SCC=$(OWLY_AWDL_RADIO_SCC) \
    -DOWLY_AWDL_SOFTWARE_SYNC=$(OWLY_AWDL_SOFTWARE_SYNC) \
    -DOWLY_NATIVE_PEER_DATA=$(OWLY_NATIVE_PEER_DATA) \
    -DOWLY_WORLD_BEACON_HINT=$(OWLY_WORLD_BEACON_HINT) \
    -DRTW89_AWDL_CHANCTX_GUARD=$(RTW89_AWDL_CHANCTX_GUARD) \
    -DOWLY_AWDL_RX_SHADOW=$(OWLY_AWDL_RX_SHADOW) \
    -DOWLY_SCC_SOCIAL_RX=$(OWLY_SCC_SOCIAL_RX) \
    -DOWLY_ABI6_RX_DEMUX=$(OWLY_ABI6_RX_DEMUX) \
    -DOWLY_ABI6_FRONT_BRIDGE=$(OWLY_ABI6_FRONT_BRIDGE) \
    -DOWLY_ABI6_C3_SCAN_OBSERVER=$(OWLY_ABI6_C3_SCAN_OBSERVER) \
    -DCONFIG_RTW89_DEBUGMSG=1 \
    -Werror=implicit-function-declaration \
    -Werror=int-conversion \
    -Werror=incompatible-pointer-types \
    -Wno-unused-variable -Wno-unused-function \
    -ferror-limit=0

# ------------------------------------------------------------------ #
# Sources                                                              #
# ------------------------------------------------------------------ #

# rtw89_core + rtw89_pci (wow.c excluded until sleep/wake; debug.c replaced
# by src/compat_rtw89/rtw89_debug_shim.c)
# core.c is compiled through src/compat_rtw89/rtw89_core_wrap.c, which includes
# it unchanged and adds one function that needs its static helpers.
CORE_SRCS := mac80211 mac mac_be phy phy_be fw cam efuse efuse_be \
             regd sar coex ps chan ser acpi util pci pci_be

# The chips and their PCIe front ends (the USB ones are left out)
CHIP_SRCS := rtw8851b rtw8851b_table rtw8851b_rfk rtw8851b_rfk_table rtw8851be \
             rtw8852a rtw8852a_table rtw8852a_rfk rtw8852a_rfk_table rtw8852ae \
             rtw8852b_common rtw8852b rtw8852b_table rtw8852b_rfk \
             rtw8852b_rfk_table rtw8852be \
             rtw8852bt rtw8852bt_rfk rtw8852bt_rfk_table rtw8852bte \
             rtw8852c rtw8852c_table rtw8852c_rfk rtw8852c_rfk_table rtw8852ce \
             rtw8922a rtw8922a_rfk rtw8922ae \
             rtw8922d rtw8922d_rfk rtw8922de

# Inherited compat runtime
COMPAT_SRCS := $(COMPAT_DIR)/rtw88_thread_call.c \
               $(COMPAT_DIR)/rtw88_compat.c

# rtw89_cfg80211.c / rtw89_mac80211.c: the code behind the upstream
# net/cfg80211.h and net/mac80211.h that the driver calls.
COMPAT89_SRCS := $(COMPAT89_DIR)/rtw89_compat.c \
                 $(COMPAT89_DIR)/rtw89_cfg80211.c \
                 $(COMPAT89_DIR)/rtw89_cfg80211_bitrate.c \
                 $(COMPAT89_DIR)/rtw89_mac80211.c \
                 $(COMPAT89_DIR)/rtw89_mlme.c \
                 $(COMPAT89_DIR)/rtw89_data.c \
                 $(COMPAT89_DIR)/rtw89_glue.c \
                 $(COMPAT89_DIR)/rtw89_core_wrap.c \
                 $(COMPAT89_DIR)/rtw89_debug_shim.c
ifeq ($(OWLY_AWDL_SOFTWARE_SYNC),1)
COMPAT89_SRCS += $(COMPAT89_DIR)/owly_awdl_sync.c $(COMPAT89_DIR)/owly_native_config.c
endif
ifeq ($(OWLY_NATIVE_PEER_DATA),1)
ifneq ($(OWLY_AWDL_SOFTWARE_SYNC),1)
$(error Native peer/data requires software sync and both rebuilt components)
endif
COMPAT89_SRCS += $(COMPAT89_DIR)/owly_native_link.c
endif
# Link the AWDL RX codec only in experimental observer builds.
ifeq ($(OWLY_AWDL_RX_SHADOW),1)
COMPAT89_SRCS += $(COMPAT89_DIR)/owly_awdl_frame.c $(COMPAT89_DIR)/owly_awdl_shadow.c
endif
ifeq ($(OWLY_ABI6_RX_DEMUX),1)
ifneq ($(OWLY_AWDL_RX_SHADOW),1)
$(error ABI6 RX demux requires the existing AWDL frame codec / shadow build)
endif
ifneq ($(OWLY_SCC_SOCIAL_RX),1)
$(error ABI6 RX demux requires SCC social RX)
endif
COMPAT89_SRCS += $(COMPAT89_DIR)/owly_abi6_rx.c
endif

DRIVER_OBJS   := $(patsubst %,$(BUILD_DIR)/rtw89/%.o,$(CORE_SRCS) $(CHIP_SRCS))
COMPAT_OBJS   := $(patsubst $(COMPAT_DIR)/%.c,$(BUILD_DIR)/compat/%.o,$(COMPAT_SRCS))
COMPAT89_OBJS := $(patsubst $(COMPAT89_DIR)/%.c,$(BUILD_DIR)/compat_rtw89/%.o,$(COMPAT89_SRCS))

# Firmware loader + the images from firmware/, embedded as zlib blobs. The table
# is empty until `make fetch-firmware` has been run.
GEN_DIR       := $(BUILD_DIR)/gen
FW_BLOBS_C    := $(GEN_DIR)/fw_blobs.c
FW_BINS       := $(wildcard $(FIRMWARE_DIR)/*.bin)
FW_OBJS       := $(BUILD_DIR)/fw/rtw88_firmware.o $(BUILD_DIR)/fw/fw_blobs.o \
                 $(BUILD_DIR)/fw/rtw89_crypto.o $(BUILD_DIR)/fw/rtw89_tkip.o
# Plain kernel C: rtw88_firmware.c is written against IOKit, not the Linux shims.
FW_CFLAGS     := $(KEXT_FLAGS) $(LOGRING_DEF) -std=gnu11 -DKERNEL -I$(COMPAT_DIR)

# WPA3: hostap's SAE code on Mbed TLS (third_party/), adapted by
# src/compat_rtw89/rtw89_hostap.c and the stand-in headers in hostap/.
SAE_INC  := -I$(COMPAT89_DIR)/hostap -I$(PROJ_ROOT)/third_party/hostap/src \
            -I$(PROJ_ROOT)/third_party/hostap/src/utils -I$(PROJ_ROOT)/third_party/hostap/src/common \
            -I$(PROJ_ROOT)/third_party/mbedtls/include -I$(PROJ_ROOT)/third_party/mbedtls/library \
            -I$(COMPAT89_DIR) -DMBEDTLS_CONFIG_FILE='"rtw89_mbedtls_config.h"'
SAE_SRCS := third_party/hostap/src/common/sae.c third_party/hostap/src/common/dragonfly.c \
            $(COMPAT89_DIR)/rtw89_wpabuf.c \
            $(addprefix third_party/mbedtls/library/,bignum.c bignum_core.c ecp.c ecp_curves.c \
                constant_time.c platform_util.c) \
            $(COMPAT89_DIR)/rtw89_hostap.c $(COMPAT89_DIR)/rtw89_sae.c
# The same files built for the kernel: plain C with the stand-in libc headers
# (hostap/kernel_libc) in front of the SDK's, the driver's IOLog redirect, and
# no warnings for code that is not ours.
SAE_KFLAGS := $(KEXT_FLAGS) $(LOGRING_DEF) -std=gnu11 -DKERNEL -w \
              -I$(COMPAT89_DIR)/hostap/kernel_libc $(SAE_INC)
SAE_KOBJS  := $(patsubst %.c,$(BUILD_DIR)/sae/%.o,$(notdir $(SAE_SRCS)))

ALL_OBJS      := $(DRIVER_OBJS) $(COMPAT_OBJS) $(COMPAT89_OBJS) $(FW_OBJS) $(SAE_KOBJS)

# ------------------------------------------------------------------ #
# Targets                                                              #
# ------------------------------------------------------------------ #

.PHONY: front all compile errors link hosttest saetest kext fetch-firmware bundle release clean

all: compile

compile: $(ALL_OBJS)
	@echo "  OK   all $(words $(ALL_OBJS)) objects compiled"

# Each object's compiler output also lands in build/log/<name>.log so a
# `make -k` run leaves a complete, per-file error record.
$(BUILD_DIR)/rtw89/%.o: $(RTW89_SRC)/%.c
	@mkdir -p $(dir $@) $(BUILD_DIR)/log
	@echo "  CC   $*.c"
	@$(CC) $(DRIVER_CFLAGS) -c $< -o $@ 2> $(BUILD_DIR)/log/$*.log || { cat $(BUILD_DIR)/log/$*.log >&2; exit 1; }

$(BUILD_DIR)/compat/%.o: $(COMPAT_DIR)/%.c
	@mkdir -p $(dir $@) $(BUILD_DIR)/log
	@echo "  CC   compat/$*.c"
	@$(CC) $(DRIVER_CFLAGS) -c $< -o $@ 2> $(BUILD_DIR)/log/compat_$*.log || { cat $(BUILD_DIR)/log/compat_$*.log >&2; exit 1; }

$(BUILD_DIR)/compat_rtw89/%.o: $(COMPAT89_DIR)/%.c
	@mkdir -p $(dir $@) $(BUILD_DIR)/log
	@echo "  CC   compat_rtw89/$*.c"
	@$(CC) $(DRIVER_CFLAGS) -c $< -o $@ 2> $(BUILD_DIR)/log/compat89_$*.log || { cat $(BUILD_DIR)/log/compat89_$*.log >&2; exit 1; }

$(FW_BLOBS_C): $(FW_BINS) tools/gen_fw_blobs.py
	@python3 tools/gen_fw_blobs.py $(FIRMWARE_DIR) $@

$(BUILD_DIR)/fw/rtw88_firmware.o: $(COMPAT_DIR)/rtw88_firmware.c
	@mkdir -p $(dir $@) $(BUILD_DIR)/log
	@echo "  CC   compat/rtw88_firmware.c"
	@$(CC) $(FW_CFLAGS) -c $< -o $@ 2> $(BUILD_DIR)/log/fw_rtw88_firmware.log || { cat $(BUILD_DIR)/log/fw_rtw88_firmware.log >&2; exit 1; }

# Self-contained C (no Linux shims), shared with the userspace smoke test.
$(BUILD_DIR)/fw/rtw89_crypto.o: $(COMPAT89_DIR)/rtw89_crypto.c
	@mkdir -p $(dir $@) $(BUILD_DIR)/log
	@echo "  CC   compat_rtw89/rtw89_crypto.c"
	@$(CC) $(FW_CFLAGS) -Wall -c $< -o $@ 2> $(BUILD_DIR)/log/fw_rtw89_crypto.log || { cat $(BUILD_DIR)/log/fw_rtw89_crypto.log >&2; exit 1; }

# TKIP for the group frames of WPA/WPA2 mixed networks: self-contained C too.
$(BUILD_DIR)/fw/rtw89_tkip.o: $(COMPAT89_DIR)/rtw89_tkip.c $(COMPAT89_DIR)/rtw89_tkip.h
	@mkdir -p $(dir $@) $(BUILD_DIR)/log
	@echo "  CC   compat_rtw89/rtw89_tkip.c"
	@$(CC) $(FW_CFLAGS) -Wall -c $< -o $@ 2> $(BUILD_DIR)/log/fw_rtw89_tkip.log || { cat $(BUILD_DIR)/log/fw_rtw89_tkip.log >&2; exit 1; }

$(BUILD_DIR)/fw/fw_blobs.o: $(FW_BLOBS_C)
	@mkdir -p $(dir $@) $(BUILD_DIR)/log
	@echo "  CC   gen/fw_blobs.c"
	@$(CC) $(FW_CFLAGS) -c $< -o $@ 2> $(BUILD_DIR)/log/fw_fw_blobs.log || { cat $(BUILD_DIR)/log/fw_fw_blobs.log >&2; exit 1; }

errors:
	@python3 tools/errsum.py $(BUILD_DIR)/log $(BUILD_DIR)/log/compile-status.md

# Everything except the IOKit glue in one relocatable object. Fails if a symbol
# is left that the kernel does not have, i.e. a Linux function nobody provides.
LINKED_OBJ := $(BUILD_DIR)/out/AirPort_RTW89.o
link: compile
	@mkdir -p $(dir $(LINKED_OBJ))
	@ld -r $(ARCH) -o $(LINKED_OBJ) $(ALL_OBJS)
	@python3 tools/check_imports.py $(LINKED_OBJ) $(BUILD_DIR)/log/kernel-imports.md

# rtw89 asks for the highest firmware format it knows first (RTW8852B_FW_FORMAT_MAX
# = 2 -> rtw8852b_fw-2.bin) and only then falls back to older ones.
# Userspace smoke test: the same linked object as the kext, with pthread-based
# stand-ins for its kernel imports and a PCI device that does not answer. Run it
# before every kext load; a crash here would have been a panic there.
HOSTTEST := $(BUILD_DIR)/out/hosttest
HOST_OBJS := $(BUILD_DIR)/out/host_main.o $(BUILD_DIR)/out/host_kernel.o $(BUILD_DIR)/out/selftest.o
# Runs one smoke-test binary: $(call hostrun,<binary>,<args>,<log name>)
# PCI IDs of the chips other than the RTL8852BE (b852), one or two per family
OTHER_CHIP_IDS := b851 8852 a85a b85b b520 c852 8922 892b 892d 882d 895d

#
# QUICK=1 tests only the card this is developed on: the RTL8852BE, register
# fill 00, one emulated-chip round. That is what breaks while writing code, and
# it is the difference between waiting out one run and waiting out all of them.
#
# It is not enough before a load or a release: the other chips are where rtw89
# nulls an operation this one has (an RTL8852AE panicked on join for exactly
# that reason), the ff fill is where an uninitialised register read shows up,
# and the wide rounds cover 160 MHz and EHT. `make kext` and `make release`
# run everything; use QUICK while iterating and once without it before you
# install.
#
# Each entry is "<arguments>:<log name>", quoted because the arguments have
# spaces in them: make pastes the text and the shell's own loop parses it.
ifeq ($(QUICK),1)
HOST_RUNS      := "00:hosttest_00"
HOST_FAKE_RUNS := "00 ok:hosttest_fakechip"
HOST_CHIP_IDS  :=
HOST_SAE       :=
HOST_LOGS      := hosttest_00 hosttest_fakechip
else
HOST_RUNS      := "00:hosttest_00" "ff:hosttest_ff"
HOST_FAKE_RUNS := "00 ok:hosttest_fakechip" "00 ok c852:hosttest_tx6" "00 wide c852:hosttest_wide_8852ce" \
                  "00 wide c852 eht:hosttest_wide_eht"
HOST_CHIP_IDS  := $(OTHER_CHIP_IDS)
HOST_SAE       := yes
HOST_LOGS      := hosttest_00 hosttest_ff hosttest_fakechip hosttest_tx6 \
                  hosttest_wide_8852ce hosttest_wide_eht sae_test_kernel
endif

define hostrun
	@echo "  RUN  $(1) $(2)"
	@perl -e 'alarm 600; exec @ARGV' $(1) $(2) > $(BUILD_DIR)/log/$(3).log 2>&1; \
	    rc=$$?; grep -E '^==|WARN|BUG|HOST:|mlme\]' $(BUILD_DIR)/log/$(3).log; \
	    [ $$rc -eq 0 ] || { echo "  hosttest FAILED (exit $$rc), see $(BUILD_DIR)/log/$(3).log"; exit 1; }
endef

SAETEST  := $(BUILD_DIR)/out/sae_test

vpath %.c third_party/hostap/src/common third_party/mbedtls/library $(COMPAT89_DIR)

$(BUILD_DIR)/sae/%.o: %.c
	@mkdir -p $(dir $@) $(BUILD_DIR)/log
	@echo "  CC   sae/$*.c"
	@$(CC) $(SAE_KFLAGS) -c $< -o $@ 2> $(BUILD_DIR)/log/sae_$*.log || { cat $(BUILD_DIR)/log/sae_$*.log >&2; exit 1; }

# The SAE exchange in userspace, both sides (tools/hosttest/sae_test.c).
saetest:
	@mkdir -p $(BUILD_DIR)/out $(BUILD_DIR)/log
	@$(CC) $(ARCH) $(MINOS) -O1 -g -w $(SAE_INC) $(SAE_SRCS) $(COMPAT89_DIR)/rtw89_crypto.c tools/hosttest/sae_test.c \
	    -o $(SAETEST) 2> $(BUILD_DIR)/log/sae_test_build.log \
	    || { grep -E 'error' $(BUILD_DIR)/log/sae_test_build.log >&2; exit 1; }
	$(call hostrun,$(SAETEST),,sae_test)

.PHONY: scanrequesttest driveravailtest
scanrequesttest:
	@mkdir -p $(BUILD_DIR)/out
	@$(CXX) $(ARCH) $(MINOS) -isysroot $(SDK) -std=c++11 -D__IO80211_TARGET=__MAC_13_0 -idirafter $(MKSDK)/Headers \
	    tools/hosttest/scan_request_test.cpp -o $(BUILD_DIR)/out/scan_request_test
	@$(BUILD_DIR)/out/scan_request_test

driveravailtest:
	@mkdir -p $(BUILD_DIR)/out
	@$(CXX) $(ARCH) $(MINOS) -isysroot $(SDK) -std=gnu++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined \
	    -I$(KEXT_SRC) tools/hosttest/driver_avail_test.cpp -o $(BUILD_DIR)/out/driver_avail_test
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/out/driver_avail_test

.PHONY: tx6test
tx6test:
	@mkdir -p $(BUILD_DIR)/out
	@$(CXX) $(ARCH) $(MINOS) -isysroot $(SDK) -std=gnu++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined \
	    -I$(KEXT_SRC) -I$(COMPAT89_DIR) tools/hosttest/tx6_test.cpp -o $(BUILD_DIR)/out/tx6_test
	@ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 $(BUILD_DIR)/out/tx6_test

hosttest: link scanrequesttest driveravailtest tx6test
	@$(CC) $(ARCH) $(MINOS) -c -O1 -g -Wall -o $(BUILD_DIR)/out/host_kernel.o tools/hosttest/host_kernel.c
	@$(CC) $(ARCH) $(MINOS) -c -O1 -g -Wall -DOWLY_NATIVE_PEER_DATA=$(OWLY_NATIVE_PEER_DATA) -I$(COMPAT89_DIR) -o $(BUILD_DIR)/out/host_main.o tools/hosttest/host_main.c
	@$(CC) $(DRIVER_CFLAGS) -MF /dev/null -c tools/hosttest/selftest.c -o $(BUILD_DIR)/out/selftest.o 2> $(BUILD_DIR)/log/hosttest_selftest.log \
	    || { grep -E 'error' $(BUILD_DIR)/log/hosttest_selftest.log >&2; exit 1; }
	@$(CC) $(DRIVER_CFLAGS) -MF /dev/null -c tools/hosttest/fakechip_core.c -o $(BUILD_DIR)/out/fakechip_core.o 2> $(BUILD_DIR)/log/hosttest_fakechip_core.log \
	    || { grep -E 'error' $(BUILD_DIR)/log/hosttest_fakechip_core.log >&2; exit 1; }
	@$(CC) $(ARCH) $(MINOS) -o $(HOSTTEST) $(HOST_OBJS) $(LINKED_OBJ) -lz
	@$(CC) $(ARCH) $(MINOS) -o $(HOSTTEST)_fakechip $(HOST_OBJS) $(BUILD_DIR)/out/fakechip_core.o \
	    $(filter-out $(BUILD_DIR)/compat_rtw89/rtw89_core_wrap.o,$(ALL_OBJS)) -lz
	@$(CC) $(ARCH) $(MINOS) -c -O1 -g -w $(filter-out -DMBEDTLS%,$(SAE_INC)) tools/hosttest/sae_test.c -o $(BUILD_DIR)/out/sae_test_main.o
	@$(CC) $(ARCH) $(MINOS) -o $(SAETEST)_kernel $(BUILD_DIR)/out/sae_test_main.o $(SAE_KOBJS) \
	    $(BUILD_DIR)/fw/rtw89_crypto.o $(BUILD_DIR)/out/host_kernel.o
	@#
	@# Every run below at once. They are separate processes over separate
	@# emulated chips and share no state, and almost all of their time is
	@# spent asleep: the association tests wait out beacons, handshakes,
	@# retries and the 30 s scan cache in real time. Run one after another
	@# that was about twenty minutes of a build on a machine that was idle
	@# throughout. A recipe line is its own shell, so the launches and the
	@# wait have to stay in this one line.
	@#
	@rm -f $(BUILD_DIR)/log/*.failed; \
	for a in $(HOST_RUNS); do \
	    perl -e 'alarm 600; exec @ARGV' $(HOSTTEST) $${a%%:*} \
	        > $(BUILD_DIR)/log/$${a#*:}.log 2>&1 \
	        || echo "  hosttest FAILED ($${a%%:*}), see $(BUILD_DIR)/log/$${a#*:}.log" \
	        > $(BUILD_DIR)/log/$${a#*:}.failed & \
	done; \
	for a in $(HOST_FAKE_RUNS); do \
	    perl -e 'alarm 900; exec @ARGV' $(HOSTTEST)_fakechip $${a%%:*} \
	        > $(BUILD_DIR)/log/$${a#*:}.log 2>&1 \
	        || echo "  hosttest FAILED ($${a%%:*}), see $(BUILD_DIR)/log/$${a#*:}.log" \
	        > $(BUILD_DIR)/log/$${a#*:}.failed & \
	done; \
	[ -z "$(HOST_SAE)" ] || perl -e 'alarm 600; exec @ARGV' $(SAETEST)_kernel \
	    > $(BUILD_DIR)/log/sae_test_kernel.log 2>&1 \
	    || echo "  sae_test FAILED, see $(BUILD_DIR)/log/sae_test_kernel.log" \
	    > $(BUILD_DIR)/log/sae_test_kernel.failed & \
	for id in $(HOST_CHIP_IDS); do for fill in 00 ff; do \
	    perl -e 'alarm 600; exec @ARGV' $(HOSTTEST) $$fill dead $$id \
	        > $(BUILD_DIR)/log/hosttest_$${id}_$$fill.log 2>&1 \
	        || echo "  hosttest FAILED for 10ec:$$id ($$fill), see $(BUILD_DIR)/log/hosttest_$${id}_$$fill.log" \
	        > $(BUILD_DIR)/log/hosttest_$${id}_$$fill.failed & \
	done; done; \
	wait
	@# what each of them said, in the order they used to run in
	@for n in $(HOST_LOGS); do \
	    echo "  RUN  $$n"; \
	    grep -E '^==|WARN|BUG|HOST:|mlme\]' $(BUILD_DIR)/log/$$n.log; \
	done
	@for id in $(HOST_CHIP_IDS); do \
	    echo "  RUN  10ec:$$id dead device: probe returned $$(grep -m1 'probe returned' $(BUILD_DIR)/log/hosttest_$${id}_00.log | sed 's/.*probe returned //')"; \
	done
	@if ls $(BUILD_DIR)/log/*.failed >/dev/null 2>&1; then \
	    cat $(BUILD_DIR)/log/*.failed; rm -f $(BUILD_DIR)/log/*.failed; exit 1; fi

# ------------------------------------------------------------------ #
# Kext bundle                                                          #
# ------------------------------------------------------------------ #

# IOKit side: C++ against MacKernelSDK only. It talks to the Linux side through
# src/compat_rtw89/rtw89_glue.h and never sees the compat headers.
KEXT_SRC      := $(PROJ_ROOT)/src/kext
KEXT_CXXFLAGS := -DOWLY_NATIVE_PEER_DATA=$(OWLY_NATIVE_PEER_DATA) -DOWLY_AWDL_SERVICE_LIFECYCLE=$(OWLY_AWDL_SERVICE_LIFECYCLE) -DOWLY_AWDL_SOFTWARE_SYNC=$(OWLY_AWDL_SOFTWARE_SYNC) -DOWLY_ABI6_GET117_CONTRACT=$(OWLY_ABI6_GET117_CONTRACT) -DOWLY_ABI6_C3_SCAN_OBSERVER=$(OWLY_ABI6_C3_SCAN_OBSERVER) -DOWLY_ABI6_FRONT_BRIDGE=$(OWLY_ABI6_FRONT_BRIDGE) -DOWLY_BACKEND_REAL_VIF=$(OWLY_BACKEND_REAL_VIF) $(ARCH) $(MINOS) -isysroot $(SDK) -nostdinc \
                 -std=gnu++17 -O2 -fno-strict-aliasing -mkernel -fapple-kext -fno-rtti \
                 -fno-exceptions \
                 -fno-builtin -fno-common -fno-stack-protector \
                 -DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT \
                 -D__PRIVATE_SPI__ -D__IO80211_TARGET=__MAC_13_0 \
                 -I$(MKSDK)/Headers -I$(COMPAT89_DIR) -Wall -MMD -MP
KEXT_OBJS     := $(BUILD_DIR)/kext/AirPortRTW89.o $(BUILD_DIR)/kext/AirPortRTW89Native.o \
                 $(BUILD_DIR)/kext/rtw89_logring.o \
                 $(BUILD_DIR)/kext/kmod_info.o
KEXT_BUNDLE   := $(BUILD_DIR)/out/AirPort_RTW89.kext
KEXT_BIN      := $(KEXT_BUNDLE)/Contents/MacOS/AirPort_RTW89

$(BUILD_DIR)/kext/%.o: $(KEXT_SRC)/%.cpp
	@mkdir -p $(dir $@)
	@echo "  CXX  kext/$*.cpp"
	@$(CXX) $(KEXT_CXXFLAGS) $(LOGRING_DEF) -c $< -o $@

$(BUILD_DIR)/kext/%.o: $(KEXT_SRC)/%.c
	@mkdir -p $(dir $@)
	@echo "  CC   kext/$*.c"
	@$(CC) $(FW_CFLAGS) -c $< -o $@

# The front: the IO80211Controller, injected by OpenCore (src/front/rtw89_front_api.h).
# Every symbol it leaves undefined has to come from the kernel or from the
# injected family: one that comes from neither does not fail the build, it
# fails the boot, silently and with no Wi-Fi. So the family is checked against
# here, out of the same copy the EFI installs.
FRONT_SRC    := $(PROJ_ROOT)/src/front
FAMILY_BIN   := $(PROJ_ROOT)/efi/kit/IO80211FamilyLegacy.kext/Contents/MacOS/IO80211FamilyLegacy
# OWLY_NATIVEFRONT_VIF_OBSERVER_BEGIN: 0 preserves the existing frontend.
RTW89_AWDL_NATIVE_FRONT_OBSERVE ?= 1
# RC3: creation is separately opt-in; default "make front" must be fail-closed.
OWLY_GATE14_REAL_VIF ?= 1
# ABI6 native P2P subclass test, only after Cap12 virtual GET bridge.
# Source-only opt-in. Does not create AWDL data path or enable TX.
OWLY_ABI6_NATIVE_P2P_FACTORY ?= 1
ifneq ($(filter-out 0 1,$(OWLY_ABI6_NATIVE_P2P_FACTORY)),)
$(error OWLY_ABI6_NATIVE_P2P_FACTORY must be 0 or 1)
endif
ifeq ($(OWLY_ABI6_NATIVE_P2P_FACTORY),1)
ifneq ($(OWLY_GATE14_REAL_VIF),1)
$(error ABI6 P2P subclass requires Gate14 real VIF=1)
endif
ifneq ($(OWLY_BACKEND_REAL_VIF),1)
$(error ABI6 P2P subclass requires real backend VIF=1)
endif
ifneq ($(RTW89_AWDL_NATIVE_FRONT_OBSERVE),1)
$(error ABI6 P2P subclass requires native lifecycle observation=1)
endif
endif
# OWLY_NATIVEFRONT_VIF_OBSERVER_END
ifeq ($(OWLY_GATE14_REAL_VIF),1)
ifneq ($(OWLY_BACKEND_REAL_VIF),1)
$(error Armed Gate14 front requires OWLY_BACKEND_REAL_VIF=1; rebuild both kexts)
endif
ifneq ($(RTW89_AWDL_NATIVE_FRONT_OBSERVE),1)
$(error Armed Gate14 front requires native lifecycle=1)
endif
endif
ifeq ($(OWLY_BACKEND_REAL_VIF),1)
ifneq ($(OWLY_GATE14_REAL_VIF),1)
$(error Real backend VIF requires armed Gate14 frontend in matching build)
endif
endif
FRONT_BUNDLE := $(BUILD_DIR)/out/AirPortRTW89Front.kext
front:
	@rm -rf $(FRONT_BUNDLE)
	@mkdir -p $(FRONT_BUNDLE)/Contents/MacOS $(BUILD_DIR)/front
	@cp $(FRONT_SRC)/Info.plist $(FRONT_BUNDLE)/Contents/Info.plist
	@echo "  CXX  front/AirPortRTW89Front.cpp"
	@$(CXX) $(KEXT_CXXFLAGS) -D__IO80211_TARGET=__MAC_13_0 -Wno-inconsistent-missing-override \
	    -DRTW89_AWDL_NATIVE_FRONT_OBSERVE=$(RTW89_AWDL_NATIVE_FRONT_OBSERVE) \
	    -DOWLY_GATE14_REAL_VIF=$(OWLY_GATE14_REAL_VIF) \
	    -DOWLY_ABI6_NATIVE_P2P_FACTORY=$(OWLY_ABI6_NATIVE_P2P_FACTORY) \
	    -c $(FRONT_SRC)/AirPortRTW89Front.cpp -o $(BUILD_DIR)/front/AirPortRTW89Front.o
	@$(CC) $(FW_CFLAGS) -c $(FRONT_SRC)/kmod_info.c -o $(BUILD_DIR)/front/kmod_info.o
	@$(CXX) $(ARCH) $(MINOS) -isysroot $(SDK) -nostdlib -Xlinker -kext \
	    -L$(MKSDK)/Library/x86_64 $(BUILD_DIR)/front/AirPortRTW89Front.o \
	    $(BUILD_DIR)/front/kmod_info.o -lkmod -lcc_kext \
	    -o $(FRONT_BUNDLE)/Contents/MacOS/AirPortRTW89Front
	@codesign --force --sign - $(FRONT_BUNDLE) 2>/dev/null || true
	@echo "  KEXT $(FRONT_BUNDLE)"
	@if [ -n "$${RTW89_KDK:-}" ]; then \
	    python3 tools/check_kpi.py $(FRONT_BUNDLE); \
	 else \
	    python3 tools/check_imports.py $(FRONT_BUNDLE)/Contents/MacOS/AirPortRTW89Front \
	        $(BUILD_DIR)/log/front-imports.md --also $(FAMILY_BIN); \
	 fi

# The smoke test gates the bundle: nothing gets packaged that crashed there.
# It runs again only when what it tests has changed since it last passed
# (`make hosttest` runs it regardless): most of its time is the dead-device
# runs waiting out each chip's power-on timeouts.
# A quick round gets its own stamp, so a full build after one still runs the
# full set rather than finding a stamp newer than the sources and skipping it.
ifeq ($(QUICK),1)
HOSTTEST_STAMP := $(BUILD_DIR)/out/hosttest.passed.quick
else
HOSTTEST_STAMP := $(BUILD_DIR)/out/hosttest.passed
endif
$(HOSTTEST_STAMP): $(ALL_OBJS) $(wildcard tools/hosttest/*.c tools/hosttest/*.cpp) $(SAE_SRCS) \
                   $(COMPAT89_DIR)/rtw89_crypto.c $(COMPAT89_DIR)/rtw89_tkip.c \
                   $(KEXT_SRC)/rtw89_scan_ioctl.hpp $(KEXT_SRC)/rtw89_driver_avail.hpp \
                   $(KEXT_SRC)/TX6Board.hpp $(KEXT_SRC)/TX6ScanPolicy.hpp Makefile
	@rm -f $@
	@$(MAKE) --no-print-directory hosttest
	@touch $@

#
# NOTEST=1 builds the kext without running the smoke tests at all. They are
# what stands between a mistake and a panic on the machine this is developed
# on, so this is for iterating on code that is not going to be loaded yet.
# Run `make hosttest` before you install.
#
ifeq ($(NOTEST),1)
# Still the objects themselves: the stamp was carrying that dependency, and
# without it this linked whatever was last compiled. It caught itself on the
# KPI check -- an undefined symbol whose source had been edited minutes
# earlier -- which is the sort of thing that otherwise reaches the machine.
KEXT_DEPS := $(ALL_OBJS)
else
KEXT_DEPS := $(HOSTTEST_STAMP)
endif

kext: $(KEXT_DEPS) $(KEXT_OBJS) $(KEXT_SRC)/Info.plist
	@rm -rf $(BUILD_DIR)/out/AirPort_RTW89.kext
	@mkdir -p $(dir $(KEXT_BIN))
	@cp $(KEXT_SRC)/Info.plist $(KEXT_BUNDLE)/Contents/Info.plist
	@$(CXX) $(ARCH) $(MINOS) -isysroot $(SDK) -nostdlib -Xlinker -kext \
	    -L$(MKSDK)/Library/x86_64 $(ALL_OBJS) $(KEXT_OBJS) -lkmod -lcc_kext -o $(KEXT_BIN)
	@codesign --force --sign - $(KEXT_BUNDLE) 2>/dev/null || true
	@echo "  KEXT $(KEXT_BUNDLE)"
	@python3 tools/check_kpi.py $(KEXT_BUNDLE)
	@$(CC) $(ARCH) $(MINOS) -O2 -Wall -o $(BUILD_DIR)/out/rtw89ctl tools/rtw89ctl.c -framework IOKit -framework CoreFoundation
	@echo "  TOOL $(BUILD_DIR)/out/rtw89ctl"

# Realtek's firmware for each chip, the newest format its driver takes, and
# Realtek's terms for redistributing it; linux-firmware at a fixed commit.
FW_COMMIT := d947e4e8e314e9254a1242dc1a5d9cede2cce33d
FW_NAMES  := rtw8851b_fw-1.bin rtw8852a_fw-1.bin rtw8852b_fw-2.bin rtw8852bt_fw.bin \
             rtw8852c_fw-2.bin rtw8922a_fw-4.bin rtw8922d_fw.bin rtw8922ds_fw.bin
FW_BASE   := https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain

fetch-firmware:
	@mkdir -p $(FIRMWARE_DIR)
	@for f in $(FW_NAMES); do \
	    echo "  GET  rtw89/$$f"; \
	    curl -fsSL -m 300 --output $(FIRMWARE_DIR)/$$f "$(FW_BASE)/rtw89/$$f?id=$(FW_COMMIT)" || exit 1; \
	done
	@curl -fsSL -m 60 --output $(FIRMWARE_DIR)/LICENCE.rtlwifi_firmware.txt \
	    "$(FW_BASE)/LICENSES/LICENCE.rtlwifi_firmware.txt?id=$(FW_COMMIT)"
	@cd $(FIRMWARE_DIR) && shasum -a 256 -c SHA256SUMS

# The kext as it is installed: the driver, with the front inside it as a
# plugin (OpenCore loads Contents/PlugIns/ kexts as entries of their own, after
# IO80211FamilyLegacy) and the licences that must travel with the firmware and
# the GPL code in Contents/Resources. build/out/bundle/AirPort_RTW89.kext.
BUNDLE := $(BUILD_DIR)/out/bundle/AirPort_RTW89.kext

# ---- RTLAirLink's Lilu event bridge (bridge/), nested in the bundle ----
# It hooks the family's event user client for wifip2pd, and only for the
# front it was built with: the front's UUID is written into the copy of
# Plugin.cpp that is compiled (as RTLAirLink's build.py does). Active only
# with the boot-args -owlyeb1 owlyebstage=4.
BRIDGE_DIR    := $(PROJ_ROOT)/bridge
BRIDGE_BUNDLE := $(BUILD_DIR)/out/OwlyAirLinkBridge.kext
BRIDGE_BIN    := $(BRIDGE_BUNDLE)/Contents/MacOS/OwlyAirLinkBridge
BRIDGE_OBJ    := $(BUILD_DIR)/bridge
BRIDGE_VER    := $(shell /usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' $(BRIDGE_DIR)/Info.plist 2>/dev/null)
CLANG_RES     := $(shell xcrun clang -print-resource-dir 2>/dev/null)
BRIDGE_COMMON := $(ARCH) $(MINOS) -isysroot $(SDK) -nostdinc \
                 -isystem $(CLANG_RES)/include -I$(MKSDK)/Headers \
                 -I$(BRIDGE_DIR)/vendor/Lilu -I$(BRIDGE_DIR)/src \
                 -O2 -fno-strict-aliasing -fwrapv -mkernel -fno-exceptions \
                 -fno-builtin -fno-common -fno-stack-protector -fno-omit-frame-pointer \
                 -DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT -D__PRIVATE_SPI__ \
                 -DPRODUCT_NAME=OwlyAirLinkBridge -DMODULE_VERSION=$(BRIDGE_VER) \
                 -DLILU_CUSTOM_KMOD_INIT=1 -DLILU_CUSTOM_IOKIT_INIT=1 \
                 -Wall -Wextra -Wframe-larger-than=1024
BRIDGE_CXX    := -std=gnu++17 -fapple-kext -fno-rtti
FRONT_UUID     = $(shell xcrun dwarfdump --uuid $(FRONT_BUNDLE)/Contents/MacOS/AirPortRTW89Front | sed -n 's/^UUID: \([0-9A-F-]*\) (x86_64).*/\1/p')

.PHONY: bridge
bridge: front
	@mkdir -p $(BRIDGE_OBJ) $(BRIDGE_BUNDLE)/Contents/MacOS
	@python3 tools/bind_bridge.py "$(FRONT_UUID)" $(BRIDGE_DIR)/src/Plugin.cpp $(BRIDGE_OBJ)/Plugin.cpp
	@echo "  CC   bridge (Lilu plugin, bound to front $(FRONT_UUID))"
	@$(CC) $(BRIDGE_COMMON) -std=gnu11 -c $(BRIDGE_DIR)/src/owly_event_core.c -o $(BRIDGE_OBJ)/core.o
	@$(CXX) $(BRIDGE_COMMON) $(BRIDGE_CXX) -c $(BRIDGE_OBJ)/Plugin.cpp -o $(BRIDGE_OBJ)/plugin.o
	@$(CXX) $(BRIDGE_COMMON) $(BRIDGE_CXX) -c $(BRIDGE_DIR)/src/Bootstrap.cpp -o $(BRIDGE_OBJ)/bootstrap.o
	@$(CXX) $(BRIDGE_COMMON) $(BRIDGE_CXX) -c $(BRIDGE_DIR)/src/Service.cpp -o $(BRIDGE_OBJ)/service.o
	@$(CXX) $(BRIDGE_COMMON) $(BRIDGE_CXX) -c $(BRIDGE_DIR)/src/Status.cpp -o $(BRIDGE_OBJ)/status.o
	@$(CXX) $(BRIDGE_COMMON) $(BRIDGE_CXX) -c $(BRIDGE_DIR)/vendor/Lilu/Library/plugin_start.cpp -o $(BRIDGE_OBJ)/start.o
	@$(CC) $(BRIDGE_COMMON) -std=gnu11 -c $(BRIDGE_DIR)/src/kmod_info.c -o $(BRIDGE_OBJ)/kmod.o
	@cp $(BRIDGE_DIR)/Info.plist $(BRIDGE_BUNDLE)/Contents/Info.plist
	@$(CXX) $(ARCH) $(MINOS) -isysroot $(SDK) -nostdlib -Xlinker -kext -L$(MKSDK)/Library/x86_64 \
	    $(BRIDGE_OBJ)/core.o $(BRIDGE_OBJ)/plugin.o $(BRIDGE_OBJ)/bootstrap.o $(BRIDGE_OBJ)/service.o \
	    $(BRIDGE_OBJ)/status.o $(BRIDGE_OBJ)/start.o $(BRIDGE_OBJ)/kmod.o -lkmod -o $(BRIDGE_BIN)
	@python3 tools/bind_bridge.py --check "$(FRONT_UUID)" $(BRIDGE_BIN)
	@/usr/bin/codesign --force --sign - --timestamp=none $(BRIDGE_BUNDLE) 2>/dev/null
	@echo "  KEXT $(BRIDGE_BUNDLE)"

bundle: kext front bridge
	@rm -rf $(BUNDLE)
	@mkdir -p $(dir $(BUNDLE))
	@cp -R $(BUILD_DIR)/out/AirPort_RTW89.kext $(BUNDLE)
	@mkdir -p $(BUNDLE)/Contents/PlugIns $(BUNDLE)/Contents/Resources
	@cp -R $(BUILD_DIR)/out/AirPortRTW89Front.kext $(BUNDLE)/Contents/PlugIns/
	@cp -R $(BRIDGE_BUNDLE) $(BUNDLE)/Contents/PlugIns/
	@python3 tools/bind_bridge.py --check-bundle $(BUNDLE)
	@cp LICENSE CREDITS.md CREDITS-RTLAirLink.md $(FIRMWARE_DIR)/LICENCE.rtlwifi_firmware.txt $(BUNDLE)/Contents/Resources/
	@cp $(BRIDGE_DIR)/vendor/Lilu/LICENSE.txt $(BUNDLE)/Contents/Resources/LICENSE-Lilu.txt
	@printf '%s\n' '$(SOURCE_COMMIT)' > $(BUNDLE)/Contents/Resources/COMMIT
	@# the front must start before the driver on the card (see its Info.plist)
	@f=$$(/usr/libexec/PlistBuddy -c 'Print :IOKitPersonalities:RTW89:IOProbeScore' $(BUNDLE)/Contents/PlugIns/AirPortRTW89Front.kext/Contents/Info.plist 2>/dev/null || echo 0); \
	 d=$$(/usr/libexec/PlistBuddy -c 'Print :IOKitPersonalities:RTW89:IOProbeScore' $(BUNDLE)/Contents/Info.plist 2>/dev/null || echo 0); \
	 [ "$$f" -gt "$$d" ] || { echo "  the front's IOProbeScore ($$f) must be above the driver's ($$d)"; exit 1; }
	@codesign --force --sign - $(BUNDLE)
	@codesign --verify --deep --strict $(BUNDLE)
	@echo "  BUNDLE $(BUNDLE) (the front and the bridge in Contents/PlugIns)"

# The downloads: AirPort_RTW89-<version>.zip, the kext and next to it the
# Kext Installer (.command for macOS, .cmd for Windows, .sh for Linux, and the
# .py they run, with efi/configure.py built in); and
# AirPort_RTW89-<version>-tools.zip for testers: efi/install.sh, rtw89ctl, the log collector, README and
# TESTING.md. The old Wi-Fi stack is not Apple's to give away here.
VERSION     := $(shell /usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' src/kext/Info.plist)
RELEASE     := AirPort_RTW89-$(VERSION)
TOOLS       := $(RELEASE)-tools
TOOLS_DIR   := $(BUILD_DIR)/release/$(TOOLS)
KEXT_DIR    := $(BUILD_DIR)/release/$(RELEASE)

# BroadTek (Bluetooth, separate repo, MIT): its release build goes next to the
# kext, as AirDrop from an iPhone and Handoff need it. Its Apple Watch key
# helper goes in too, as a folder of its own: it is installed from macOS after
# the restart, which the Kext Installer (run from any OS, on the EFI) cannot do.
BROADTEK_REL  ?= $(PROJ_ROOT)/../BroadTek-public/build/out/BroadTek-0.3.0
BROADTEK_KEXT := $(BROADTEK_REL)/BroadTek.kext
BROADTEK_WATCH := BroadTek Watch Unlock

release: bundle
	@[ -f "$(BROADTEK_KEXT)/Contents/MacOS/BroadTek" ] && [ -f "$(BROADTEK_REL)/install.sh" ] || { echo "BroadTek's release folder not found at $(BROADTEK_REL): build it (BroadTek: make release DEBUG=0) or set BROADTEK_REL=" >&2; exit 1; }
	@rm -rf $(BUILD_DIR)/release
	@mkdir -p $(KEXT_DIR) $(TOOLS_DIR)/efi/kit $(TOOLS_DIR)/tools
	@# the kext and, next to it, the installer for each OS
	@cp -R $(BUNDLE) $(KEXT_DIR)/
	@cp -R "$(BROADTEK_KEXT)" $(KEXT_DIR)/ && cp "$(BROADTEK_REL)/LICENSE" $(KEXT_DIR)/BroadTek-LICENSE.txt
	@mkdir -p "$(KEXT_DIR)/$(BROADTEK_WATCH)"
	@cp -R "$(BROADTEK_REL)/install.sh" "$(BROADTEK_REL)/uninstall.sh" "$(BROADTEK_REL)/Helper" "$(KEXT_DIR)/$(BROADTEK_WATCH)/"
	@cp -R "$(BROADTEK_KEXT)" $(TOOLS_DIR)/
	@python3 tools/embed_installer.py "$(KEXT_DIR)/Kext Installer.py"
	@cp "installer/Kext Installer.command" "installer/Kext Installer.cmd" "installer/Kext Installer.sh" $(KEXT_DIR)/
	@chmod +x "$(KEXT_DIR)/Kext Installer.command" "$(KEXT_DIR)/Kext Installer.sh" "$(KEXT_DIR)/Kext Installer.py"
	@cp efi/install.sh efi/uninstall.sh efi/configure.py efi/find_efi.sh efi/README.md $(TOOLS_DIR)/efi/
	@printf 'Put IOSkywalkFamily.kext, IO80211FamilyLegacy.kext and AMFIPass.kext here:\nsee ../README.md, "Requirements".\n' > $(TOOLS_DIR)/efi/kit/PUT-KEXTS-HERE.txt
	@printf 'Put AirPort_RTW89.kext (from %s.zip) in this folder for efi/install.sh (BroadTek.kext is here already).\n' $(RELEASE) > $(TOOLS_DIR)/PUT-AirPort_RTW89.kext-HERE.txt
	@cp $(BUILD_DIR)/out/rtw89ctl tools/collect_logs.sh $(TOOLS_DIR)/tools/
	@cp README.md TESTING.md LICENSE $(TOOLS_DIR)/
	@find $(BUILD_DIR)/release -name '.DS_Store' -delete
	@cd $(KEXT_DIR) && COPYFILE_DISABLE=1 zip -qry ../$(RELEASE).zip .
	@cd $(BUILD_DIR)/release && COPYFILE_DISABLE=1 zip -qry $(TOOLS).zip $(TOOLS)
	@echo "  ZIP  $(BUILD_DIR)/release/$(RELEASE).zip ($$(du -h $(BUILD_DIR)/release/$(RELEASE).zip | cut -f1)): AirPort_RTW89.kext and the Kext Installer, commit $$(cat $(BUNDLE)/Contents/Resources/COMMIT)"
	@echo "  ZIP  $(BUILD_DIR)/release/$(TOOLS).zip ($$(du -h $(BUILD_DIR)/release/$(TOOLS).zip | cut -f1))"

clean:
	rm -rf $(BUILD_DIR)

-include $(ALL_OBJS:.o=.d) $(KEXT_OBJS:.o=.d)
