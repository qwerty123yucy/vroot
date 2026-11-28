# vroot — Ptrace-free AArch64 rootfs runtime for Android / Termux
#
# Freestanding (-nostdlib, -mgeneral-regs-only) static ET_EXEC linked at
# 0x3000000000 with 64 KiB segment alignment (4K / 16K / 64K page-safe).

CC      ?= gcc
BUILD   ?= build
BIN     := $(BUILD)/vroot

CC_IS_CLANG := $(shell $(CC) --version 2>/dev/null | grep -ci clang)

CFLAGS  ?= -O2 -g
CFLAGS  += -std=gnu11 -ffreestanding -fno-pie \
           -fno-stack-protector -fno-asynchronous-unwind-tables -fno-builtin \
           -mgeneral-regs-only -ffixed-x18 -ffixed-x28 \
           -ffunction-sections -fdata-sections \
           -Wall -Wextra -Werror=implicit-function-declaration \
           -Werror=frame-larger-than=2048 \
           -Wno-unused-parameter -Iinclude

ifeq ($(CC_IS_CLANG),0)
CFLAGS  += -fno-tree-loop-distribute-patterns
endif

CFLAGS  += $(shell $(CC) -mno-outline-atomics -E -x c /dev/null >/dev/null 2>&1 \
             && echo -mno-outline-atomics)

LDFLAGS ?=
LDFLAGS += -static -nostdlib -Wl,-T,scripts/vroot.ld \
           -Wl,--build-id=none -Wl,-z,noexecstack -Wl,-z,max-page-size=16384 \
           -Wl,--gc-sections -Wl,-e,_start

ifeq ($(CC_IS_CLANG),0)
LDFLAGS += -no-pie
endif

CSRC := src/rt.c \
        src/seccomp.c \
        src/vfs.c \
        src/l2s.c \
        src/procfs.c \
        src/netlink.c \
        src/elf.c \
        src/rewrite.c \
        src/trap.c \
        src/main.c

ASRC := src/start.S

OBJ  := $(patsubst %,$(BUILD)/%.o,$(CSRC) $(ASRC))
DEP  := $(OBJ:.o=.d)

.PHONY: all clean test

all: $(BIN)

$(BIN): $(OBJ) scripts/vroot.ld
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $(OBJ)

$(BUILD)/%.c.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c -o $@ $<

$(BUILD)/%.S.o: %.S
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c -o $@ $<

test: $(BIN)
	@bash tests/run_tests.sh

clean:
	rm -rf $(BUILD)

-include $(DEP)
