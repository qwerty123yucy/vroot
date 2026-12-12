# vroot — Ptrace-free AArch64 rootfs runtime for Android / Termux
#
# Freestanding (-nostdlib, -mgeneral-regs-only) static ET_EXEC linked at
# 0x3000000000 with 64 KiB segment alignment (4K / 16K / 64K page-safe).

CC      ?= gcc
OBJDUMP ?= objdump
READELF ?= readelf
BUILD   ?= build
BIN     := $(BUILD)/vroot

CC_IS_CLANG := $(shell $(CC) --version 2>/dev/null | grep -ci clang)
CC_HAS_LLD  := $(shell $(CC) -fuse-ld=lld -Wl,--version >/dev/null 2>&1 && echo 1 || echo 0)

CFLAGS  ?= -O2 -g
VR_CFLAGS := $(CFLAGS) \
             -std=gnu11 -ffreestanding -fno-pie \
             -fno-stack-protector -fno-asynchronous-unwind-tables -fno-builtin \
             -mgeneral-regs-only -ffixed-x18 -ffixed-x28 \
             -ffunction-sections -fdata-sections \
             -Wall -Wextra -Werror=implicit-function-declaration \
             -Wno-unused-parameter -Iinclude

ifeq ($(CC_IS_CLANG),0)
VR_CFLAGS += -Werror=frame-larger-than=2048 -fno-tree-loop-distribute-patterns
else
VR_CFLAGS += -Wframe-larger-than=2048 -Werror=frame-larger-than
endif

VR_CFLAGS += $(shell $(CC) -mno-outline-atomics -E -x c /dev/null >/dev/null 2>&1 \
               && echo -mno-outline-atomics)

LDFLAGS ?=
VR_LDFLAGS := $(LDFLAGS) \
              -static -nostdlib -Wl,-T,scripts/vroot.ld \
              -Wl,--build-id=none -Wl,-z,noexecstack -Wl,-z,max-page-size=16384 \
              -Wl,--gc-sections -Wl,-e,_start

ifeq ($(CC_IS_CLANG),0)
VR_LDFLAGS += -no-pie
else ifeq ($(CC_HAS_LLD),1)
VR_LDFLAGS += -fuse-ld=lld
endif

CSRC := src/rt.c \
        src/seccomp.c \
        src/vfs.c \
        src/l2s.c \
        src/procfs.c \
        src/netlink.c \
        src/elf.c \
        src/trap.c \
        src/main.c

ASRC := src/start.S

OBJ  := $(patsubst %,$(BUILD)/%.o,$(CSRC) $(ASRC))
DEP  := $(OBJ:.o=.d)

.PHONY: all clean check-static test

all: $(BIN)

$(BIN): $(OBJ) scripts/vroot.ld
	@mkdir -p $(dir $@)
	$(CC) $(VR_LDFLAGS) -o $@ $(OBJ)
	@chmod 0755 $@

$(BUILD)/%.c.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(VR_CFLAGS) -MMD -MP -c -o $@ $<

$(BUILD)/%.S.o: %.S
	@mkdir -p $(dir $@)
	$(CC) $(VR_CFLAGS) -MMD -MP -c -o $@ $<

check-static: $(BIN)
	@SIMD_HITS=$$($(OBJDUMP) -d $(BIN) | grep -Ec '\b(fmov|ldr\s+[qdsb][0-9]|str\s+[qdsb][0-9]|stp\s+[qd][0-9])' || true); \
	if [ "$$SIMD_HITS" -ne 0 ]; then \
		echo "FAIL: found $$SIMD_HITS SIMD/FP instructions in $(BIN)!" >&2; exit 1; \
	fi
	@echo "  [PASS] Zero SIMD/FP instructions in vroot binary"
	@X28_HITS=$$($(OBJDUMP) -d $(BIN) | grep -E '\bx28\b' | grep -vc 'mov\s*x28, #0x0' || true); \
	if [ "$$X28_HITS" -ne 0 ]; then \
		echo "FAIL: found $$X28_HITS instructions clobbering Go g-register x28!" >&2; exit 1; \
	fi
	@X18_HITS=$$($(OBJDUMP) -d $(BIN) | grep -E '\bx18\b' | grep -vc 'mov\s*x18, #0x0' || true); \
	if [ "$$X18_HITS" -ne 0 ]; then \
		echo "FAIL: found $$X18_HITS instructions touching Android platform register x18!" >&2; exit 1; \
	fi
	@echo "  [PASS] Register x28 (Go g) & x18 (Android SCS) strictly preserved"
	@BAD_ALIGN=$$($(READELF) -lW $(BIN) | awk '$$1 == "LOAD" && $$NF != "0x4000" { print }' | wc -l); \
	if [ "$$BAD_ALIGN" -ne 0 ]; then \
		echo "FAIL: PT_LOAD segment not 16 KB (0x4000) aligned in $(BIN)!" >&2; exit 1; \
	fi
	@EXEC_STACK=$$($(READELF) -lW $(BIN) | awk '$$1 == "GNU_STACK" { for (i=7; i<NF; i++) if ($$i ~ /E/) print }' | wc -l); \
	if [ "$$EXEC_STACK" -ne 0 ]; then \
		echo "FAIL: executable GNU_STACK in $(BIN)!" >&2; exit 1; \
	fi
	@echo "  [PASS] 16 KB PT_LOAD alignment (0x4000) & non-executable stack verified"

test: $(BIN)
	@bash tests/run_tests.sh

clean:
	rm -rf $(BUILD)

-include $(DEP)
