/* src/rewrite.c — Lazy on-trap ARMv8-A CMODX `svc #0` -> `b <tramp>` rewriter.
 *
 * Architectural safety invariants:
 *   1. Zero static ELF scanning: only instruction addresses proven by the CPU
 *      to have executed `svc #0` (via SIGSYS trap) are ever considered, so
 *      .gcc_except_table / literal-pool bytes equal to 0xd4000001 are NEVER
 *      touched.
 *   2. One-shot cold syscalls are left unpatched; rewriting triggers on 2nd hit.
 *   3. Trampoline pools are mapped PROT_READ | PROT_EXEC once and populated via
 *      /proc/self/mem (FOLL_FORCE) + CTR_EL0 icache maintenance, so executing
 *      threads never race against transient mprotect() permission drops.
 *   4. ARMv8-A B2.2.5 (CMODX) guarantees concurrent execution and replacement
 *      between `SVC` and unconditional `B` without stopping sibling threads.
 */
#include "vroot.h"

extern char vr_svc_tramp_tpl[];
extern char vr_svc_tramp_back1[];
extern char vr_svc_tramp_back2[];
extern char vr_svc_tramp_bmap[];
extern char vr_svc_tramp_disp[];
extern char vr_svc_tramp_tpl_end[];

#define SVC0_INSN        0xd4000001U
#define B_OPCODE         0x14000000U
#define BRK0_INSN        0xd4200000U
#define BRANCH_MAX_DELTA (127L * 1024 * 1024) /* Conservative margin inside +-128 MiB */

#define SITE_TABLE_SZ    512
#define MAX_POOLS        32
#define POOL_SIZE        16384

#define PATCH_THRESHOLD  8U
#define SITE_PATCHED     0xfffffff1U
#define SITE_SKIP        0xfffffff2U

struct svc_site {
    volatile uintptr_t addr;
    volatile uint32_t  state; /* 1..PATCH_THRESHOLD hit count, or SITE_PATCHED/SKIP */
};

struct tramp_pool {
    uintptr_t base;
    size_t    used;
};

static struct svc_site   g_sites[SITE_TABLE_SZ];
static struct tramp_pool g_pools[MAX_POOLS];
static volatile int      g_npools = 0;
static vr_spinlock_t     g_pool_lock;

static bool is_in_tramp_pool(uintptr_t addr) {
    int n = __atomic_load_n(&g_npools, __ATOMIC_ACQUIRE);
    for (int i = 0; i < n; i++) {
        uintptr_t base = g_pools[i].base;
        if (addr >= base && addr < base + POOL_SIZE)
            return true;
    }
    return false;
}

static uint32_t encode_b(uintptr_t from, uintptr_t to) {
    int64_t delta = (int64_t)to - (int64_t)from;
    if ((delta & 3) != 0 || delta < -(1L << 27) || delta >= (1L << 27))
        return 0;
    uint32_t imm26 = (uint32_t)((uint64_t)(delta >> 2) & 0x03ffffffULL);
    return B_OPCODE | imm26;
}

/* Read memory via /proc/self/mem so concurrently unmapped pages return EIO, never SIGSEGV */
static int safe_read_mem(uintptr_t addr, void *dst, size_t len) {
    long fd = sys_openat(AT_FDCWD, "/proc/self/mem", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0)
        return (int)fd;
    ssize_t r = sys_pread64((int)fd, dst, len, (off_t)addr);
    sys_close((int)fd);
    return (r == (ssize_t)len) ? 0 : -EIO;
}

/* Detect musl/bionic thread stack-teardown sequence (munmap #215 followed by exit #93) */
static bool is_stack_teardown_site(uintptr_t svc_pc) {
    uint32_t win[6];
    if (svc_pc < 8 || safe_read_mem(svc_pc - 4, win, sizeof(win)) < 0)
        return true;
    /* win[1] is the instruction at svc_pc */
    if (win[1] != SVC0_INSN)
        return true;

    /* Check if any adjacent mov x8/w8 sets 215 (munmap) or 93 (exit) in a pair */
    for (int i = 0; i < 6; i++) {
        /* movz w8/x8, #215 => 0x52801ae8 or 0xd2801ae8; #93 => 0x52800ba8 or 0xd2800ba8 */
        uint32_t m = win[i] & 0x7fffffffU;
        if (m == 0x52801ae8U || m == 0x52800ba8U) {
            /* If another svc #0 sits within 4 instructions, skip patching */
            for (int j = 0; j < 6; j++) {
                if (j != 1 && win[j] == SVC0_INSN)
                    return true;
            }
        }
    }
    return false;
}

static uintptr_t alloc_tramp_near(uintptr_t svc_pc, size_t slot_sz) {
    slot_sz = (slot_sz + 15U) & ~15U;

    /* 1. Try existing pools within +-124 MiB */
    for (int i = 0; i < g_npools; i++) {
        if (g_pools[i].used + slot_sz > POOL_SIZE)
            continue;
        uintptr_t cand = g_pools[i].base + g_pools[i].used;
        int64_t d = (int64_t)cand - (int64_t)svc_pc;
        if (d > -BRANCH_MAX_DELTA && d < BRANCH_MAX_DELTA) {
            g_pools[i].used += slot_sz;
            return cand;
        }
    }

    if (g_npools >= MAX_POOLS)
        return 0;

    /* 2. Allocate new 16 KiB RX pool near svc_pc using progressive address hints
     * (extends out to +-126 MiB so 250+ MiB binaries like agy find free VA space). */
    static const int64_t k_offsets[] = {
        -(16L  << 20),  (16L  << 20),
        -(32L  << 20),  (32L  << 20),
        -(64L  << 20),  (64L  << 20),
        -(96L  << 20),  (96L  << 20),
        -(112L << 20),  (112L << 20),
        -(120L << 20),  (120L << 20),
        -(123L << 20),  (123L << 20),
        -(126L << 20),  (126L << 20),
        -(4L   << 20),  (4L   << 20),
    };

    for (size_t i = 0; i < sizeof(k_offsets) / sizeof(k_offsets[0]); i++) {
        int64_t target = (int64_t)svc_pc + k_offsets[i];
        if (target < 0x100000L)
            continue;
        uintptr_t hint = (uintptr_t)target & ~0xffffUL;
        if (hint >= (uintptr_t)__vr_image_start && hint < (uintptr_t)__vr_image_end)
            continue;

        void *p = sys_mmap((void *)hint, POOL_SIZE, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            continue;

        int64_t d = (int64_t)(uintptr_t)p - (int64_t)svc_pc;
        if (d <= -BRANCH_MAX_DELTA || d >= BRANCH_MAX_DELTA) {
            sys_munmap(p, POOL_SIZE);
            continue;
        }

        /* Fill pool with brk #0 traps and lock to PROT_READ | PROT_EXEC permanently */
        uint32_t *words = (uint32_t *)p;
        for (size_t w = 0; w < POOL_SIZE / 4; w++)
            words[w] = BRK0_INSN;
        vr_flush_icache((uintptr_t)p, (uintptr_t)p + POOL_SIZE);

        if (sys_mprotect(p, POOL_SIZE, PROT_READ | PROT_EXEC) < 0) {
            sys_munmap(p, POOL_SIZE);
            continue;
        }

        int idx = g_npools;
        g_pools[idx].base = (uintptr_t)p;
        g_pools[idx].used = slot_sz;
        __atomic_store_n(&g_npools, idx + 1, __ATOMIC_RELEASE);
        return (uintptr_t)p;
    }

    return 0;
}

void vr_rewrite_maybe_patch(uintptr_t svc_pc) {
    if (!g_cfg.enable_rewrite)
        return;
    if ((svc_pc & 3) != 0)
        return;
    if (svc_pc >= (uintptr_t)__vr_image_start && svc_pc < (uintptr_t)__vr_image_end)
        return;
    /* Never chain-patch `.Lpassthrough` svc #0 inside our own trampoline pools */
    if (is_in_tramp_pool(svc_pc))
        return;
    /* Never patch inside a vfork() child sharing parent VM */
    if (vr_in_vfork_child())
        return;

    uint32_t h = (uint32_t)(vr_hash_bytes(&svc_pc, sizeof(svc_pc)) & (SITE_TABLE_SZ - 1));
    struct svc_site *slot = NULL;

    for (uint32_t probe = 0; probe < 16; probe++) {
        struct svc_site *s = &g_sites[(h + probe) & (SITE_TABLE_SZ - 1)];
        uintptr_t cur = __atomic_load_n(&s->addr, __ATOMIC_ACQUIRE);
        if (cur == svc_pc) {
            slot = s;
            break;
        }
        if (cur == 0) {
            uintptr_t expected = 0;
            if (__atomic_compare_exchange_n(&s->addr, &expected, svc_pc, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                __atomic_store_n(&s->state, 1U, __ATOMIC_RELEASE);
                return; /* Cold site: count hits, patch only once hot */
            }
            if (expected == svc_pc) {
                slot = s;
                break;
            }
        }
    }

    if (!slot)
        return;

    uint32_t st = __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
    if (st == 0 || st >= PATCH_THRESHOLD)
        return;

    uint32_t hits = __atomic_add_fetch(&slot->state, 1U, __ATOMIC_ACQ_REL);
    if (hits != PATCH_THRESHOLD)
        return;

    if (is_stack_teardown_site(svc_pc)) {
        __atomic_store_n(&slot->state, SITE_SKIP, __ATOMIC_RELEASE);
        return;
    }

    size_t tpl_sz = (size_t)(vr_svc_tramp_tpl_end - vr_svc_tramp_tpl);
    if (tpl_sz > 256) {
        __atomic_store_n(&slot->state, SITE_SKIP, __ATOMIC_RELEASE);
        return;
    }

    /* Try lock so signal reentrancy never deadlocks if interrupted mid-allocation */
    if (__atomic_exchange_n(&g_pool_lock.locked, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __atomic_store_n(&slot->state, 1U, __ATOMIC_RELEASE);
        return;
    }

    uintptr_t tramp_addr = alloc_tramp_near(svc_pc, tpl_sz);
    vr_spin_unlock(&g_pool_lock);

    if (!tramp_addr) {
        __atomic_store_n(&slot->state, SITE_SKIP, __ATOMIC_RELEASE);
        return;
    }

    size_t off_back1 = (size_t)(vr_svc_tramp_back1 - vr_svc_tramp_tpl);
    size_t off_back2 = (size_t)(vr_svc_tramp_back2 - vr_svc_tramp_tpl);
    size_t off_bmap  = (size_t)(vr_svc_tramp_bmap  - vr_svc_tramp_tpl);
    size_t off_disp  = (size_t)(vr_svc_tramp_disp  - vr_svc_tramp_tpl);

    uint32_t b_back1 = encode_b(tramp_addr + off_back1, svc_pc + 4);
    uint32_t b_back2 = encode_b(tramp_addr + off_back2, svc_pc + 4);
    uint32_t b_fwd   = encode_b(svc_pc, tramp_addr);

    if (!b_back1 || !b_back2 || !b_fwd) {
        __atomic_store_n(&slot->state, SITE_SKIP, __ATOMIC_RELEASE);
        return;
    }

    uint8_t buf[256];
    memcpy(buf, vr_svc_tramp_tpl, tpl_sz);
    *(uint32_t *)(buf + off_back1) = b_back1;
    *(uint32_t *)(buf + off_back2) = b_back2;
    *(uint64_t *)(buf + off_bmap)  = (uint64_t)(uintptr_t)g_trapped_bitmap;
    *(uint64_t *)(buf + off_disp)  = (uint64_t)(uintptr_t)&vr_tramp_common;

    if (vr_write_self_mem(tramp_addr, buf, tpl_sz) < 0) {
        __atomic_store_n(&slot->state, SITE_SKIP, __ATOMIC_RELEASE);
        return;
    }
    vr_flush_icache(tramp_addr, tramp_addr + tpl_sz);

    /* Atomically replace `svc #0` with `b <tramp_addr>` via /proc/self/mem */
    if (vr_write_self_mem(svc_pc, &b_fwd, sizeof(b_fwd)) < 0) {
        __atomic_store_n(&slot->state, SITE_SKIP, __ATOMIC_RELEASE);
        return;
    }
    vr_flush_icache(svc_pc, svc_pc + 4);

    __atomic_store_n(&slot->state, SITE_PATCHED, __ATOMIC_RELEASE);
}
