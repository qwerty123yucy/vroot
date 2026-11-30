/* src/vfs.c — VFS path translation, mount-point matching, iterative symlink
 * canonicalization, lock-free seqlock directory-prefix cache, and fake-root
 * DAC_OVERRIDE retry.
 *
 * All VR_PATH_MAX working buffers are drawn from vr_arena_acquire() so every
 * C stack frame stays strictly < 1 KiB (enforced by -Wframe-larger-than=4096).
 */
#include "vroot.h"

#define DIRCACHE_SETS 64
#define DIRCACHE_WAYS 4

struct dircache_entry {
    volatile uint32_t seq;
    uint32_t          epoch;
    uint64_t          ghash;
    uint16_t          glen;
    uint16_t          hlen;
    char              guest[248];
    char              host[256];
};

static struct dircache_entry g_dircache[DIRCACHE_SETS][DIRCACHE_WAYS];
static volatile uint32_t     g_dircache_epoch = 1;
static vr_spinlock_t         g_dircache_wlock;
static uint32_t              g_dircache_hand[DIRCACHE_SETS];

void vr_vfs_init(void) {
    memset(g_dircache, 0, sizeof(g_dircache));
    g_dircache_epoch = 1;
    g_dircache_wlock.locked = 0;
}

void vr_dircache_invalidate_all(void) {
    __atomic_add_fetch(&g_dircache_epoch, 1u, __ATOMIC_RELEASE);
}

static bool dircache_lookup(const char *guest, size_t glen,
                            char gtmp[256], char htmp[256],
                            char host_out[VR_PATH_MAX], size_t *hlen_out) {
    if (glen == 0 || glen >= sizeof(g_dircache[0][0].guest))
        return false;
    uint64_t h = vr_hash_bytes(guest, glen);
    uint32_t set = (uint32_t)(h & (DIRCACHE_SETS - 1));
    uint32_t cur_epoch = __atomic_load_n(&g_dircache_epoch, __ATOMIC_ACQUIRE);

    for (int w = 0; w < DIRCACHE_WAYS; w++) {
        const struct dircache_entry *e = &g_dircache[set][w];
        uint32_t s1 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if ((s1 & 1u) || s1 == 0)
            continue;
        if (e->epoch != cur_epoch || e->ghash != h || e->glen != glen)
            continue;
        uint16_t hl = e->hlen;
        if (hl == 0 || hl >= 256)
            continue;
        memcpy(gtmp, e->guest, glen);
        memcpy(htmp, e->host, hl);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
        if (s1 != s2)
            continue;
        if (memcmp(gtmp, guest, glen) == 0) {
            memcpy(host_out, htmp, hl);
            host_out[hl] = '\0';
            *hlen_out = hl;
            return true;
        }
    }
    return false;
}

static bool has_descendant_bind_or_special(const char *guest, size_t glen) {
    if (vr_strncmp(guest, "/proc", 5) == 0 && (guest[5] == '\0' || guest[5] == '/'))
        return true;
    if (vr_strncmp(guest, "/dev", 4) == 0 && (guest[4] == '\0' || guest[4] == '/'))
        return true;
    for (uint16_t i = 0; i < g_cfg.nbinds; i++) {
        const struct vr_bind *b = &g_cfg.binds[i];
        if (b->guest_len >= glen &&
            vr_strncmp(b->guest, guest, glen) == 0 &&
            (b->guest[glen] == '\0' || b->guest[glen] == '/'))
            return true;
    }
    return false;
}

static void dircache_insert(const char *guest, size_t glen, const char *host, size_t hlen) {
    if (glen <= 1 || glen >= sizeof(g_dircache[0][0].guest) ||
        hlen == 0 || hlen >= sizeof(g_dircache[0][0].host))
        return;
    if (has_descendant_bind_or_special(guest, glen))
        return;
    if (__atomic_exchange_n(&g_dircache_wlock.locked, 1u, __ATOMIC_ACQUIRE) != 0u)
        return;

    uint64_t h = vr_hash_bytes(guest, glen);
    uint32_t set = (uint32_t)(h & (DIRCACHE_SETS - 1));
    uint32_t way = (g_dircache_hand[set]++) & (DIRCACHE_WAYS - 1);
    struct dircache_entry *e = &g_dircache[set][way];
    uint32_t cur_epoch = __atomic_load_n(&g_dircache_epoch, __ATOMIC_RELAXED);

    uint32_t odd = (e->seq + 1u) | 1u;
    __atomic_store_n(&e->seq, odd, __ATOMIC_RELEASE);
    e->epoch = cur_epoch;
    e->ghash = h;
    e->glen  = (uint16_t)glen;
    e->hlen  = (uint16_t)hlen;
    memcpy(e->guest, guest, glen);
    e->guest[glen] = '\0';
    memcpy(e->host, host, hlen);
    e->host[hlen] = '\0';
    __atomic_store_n(&e->seq, odd + 1u, __ATOMIC_RELEASE);

    vr_spin_unlock(&g_dircache_wlock);
}

static int map_guest_to_host(const char *guest, char host[VR_PATH_MAX]) {
    size_t glen = vr_strlen(guest);

    for (uint16_t i = 0; i < g_cfg.nbinds; i++) {
        const struct vr_bind *b = &g_cfg.binds[i];
        if (b->guest_len == 1) {
            if (glen == 1)
                vr_strlcpy(host, b->host, VR_PATH_MAX);
            else if ((size_t)b->host_len + glen >= VR_PATH_MAX)
                return -ENAMETOOLONG;
            else
                vr_snprintf(host, VR_PATH_MAX, "%s%s", b->host, guest);
            return 0;
        }
        if (glen >= b->guest_len &&
            memcmp(guest, b->guest, b->guest_len) == 0 &&
            (guest[b->guest_len] == '\0' || guest[b->guest_len] == '/')) {
            const char *tail = guest + b->guest_len;
            if ((size_t)b->host_len + vr_strlen(tail) >= VR_PATH_MAX)
                return -ENAMETOOLONG;
            if (*tail == '\0')
                vr_strlcpy(host, b->host, VR_PATH_MAX);
            else
                vr_snprintf(host, VR_PATH_MAX, "%s%s", b->host_len == 1 ? "" : b->host, tail);
            return 0;
        }
    }

    if (g_cfg.enable_dev && vr_strncmp(guest, "/dev/", 5) == 0) {
        const char *sub = guest + 5;
        if (vr_strcmp(sub, "null") == 0 || vr_strcmp(sub, "zero") == 0 ||
            vr_strcmp(sub, "full") == 0 || vr_strcmp(sub, "random") == 0 ||
            vr_strcmp(sub, "urandom") == 0 || vr_strcmp(sub, "tty") == 0 ||
            vr_strcmp(sub, "ptmx") == 0 ||
            vr_strcmp(sub, "pts") == 0 || vr_strncmp(sub, "pts/", 4) == 0) {
            vr_strlcpy(host, guest, VR_PATH_MAX);
            return 0;
        }
        if (vr_strcmp(sub, "console") == 0) { vr_strlcpy(host, "/dev/tty", VR_PATH_MAX); return 0; }
        if (vr_strcmp(sub, "shm") == 0)     { vr_strlcpy(host, g_cfg.shm_host, VR_PATH_MAX); return 0; }
        if (vr_strncmp(sub, "shm/", 4) == 0) {
            if (vr_strlen(g_cfg.shm_host) + vr_strlen(sub + 3) >= VR_PATH_MAX)
                return -ENAMETOOLONG;
            vr_snprintf(host, VR_PATH_MAX, "%s/%s", g_cfg.shm_host, sub + 4);
            return 0;
        }
        if (vr_strcmp(sub, "fd") == 0)      { vr_strlcpy(host, "/proc/self/fd", VR_PATH_MAX); return 0; }
        if (vr_strncmp(sub, "fd/", 3) == 0) { vr_snprintf(host, VR_PATH_MAX, "/proc/self/fd/%s", sub + 3); return 0; }
        if (vr_strcmp(sub, "stdin") == 0)   { vr_strlcpy(host, "/proc/self/fd/0", VR_PATH_MAX); return 0; }
        if (vr_strcmp(sub, "stdout") == 0)  { vr_strlcpy(host, "/proc/self/fd/1", VR_PATH_MAX); return 0; }
        if (vr_strcmp(sub, "stderr") == 0)  { vr_strlcpy(host, "/proc/self/fd/2", VR_PATH_MAX); return 0; }
    }

    if (g_cfg.enable_proc &&
        (vr_strcmp(guest, "/proc") == 0 || vr_strncmp(guest, "/proc/", 6) == 0)) {
        vr_strlcpy(host, guest, VR_PATH_MAX);
        return 0;
    }

    if (g_cfg.rootfs_len == 1) {
        vr_strlcpy(host, guest, VR_PATH_MAX);
        return 0;
    }
    if (glen == 1) {
        vr_strlcpy(host, g_cfg.rootfs, VR_PATH_MAX);
        return 0;
    }
    if ((size_t)g_cfg.rootfs_len + glen >= VR_PATH_MAX)
        return -ENAMETOOLONG;
    memcpy(host, g_cfg.rootfs, g_cfg.rootfs_len);
    memcpy(host + g_cfg.rootfs_len, guest, glen + 1);
    return 0;
}

int vr_detranslate_path(const char *host_path, char out_guest[VR_PATH_MAX]) {
    size_t hlen = vr_strlen(host_path);

    size_t shmlen = vr_strlen(g_cfg.shm_host);
    if (shmlen > 1 && hlen >= shmlen &&
        memcmp(host_path, g_cfg.shm_host, shmlen) == 0 &&
        (host_path[shmlen] == '\0' || host_path[shmlen] == '/')) {
        vr_snprintf(out_guest, VR_PATH_MAX, "/dev/shm%s", host_path + shmlen);
        return 0;
    }

    for (uint16_t i = 0; i < g_cfg.nbinds; i++) {
        const struct vr_bind *b = &g_cfg.binds[i];
        if (b->host_len > 1 && hlen >= b->host_len &&
            memcmp(host_path, b->host, b->host_len) == 0 &&
            (host_path[b->host_len] == '\0' || host_path[b->host_len] == '/')) {
            const char *tail = host_path + b->host_len;
            if (*tail == '\0')
                vr_strlcpy(out_guest, b->guest, VR_PATH_MAX);
            else if (b->guest_len == 1)
                vr_strlcpy(out_guest, tail, VR_PATH_MAX);
            else
                vr_snprintf(out_guest, VR_PATH_MAX, "%s%s", b->guest, tail);
            return 0;
        }
    }

    if (g_cfg.rootfs_len == 1) {
        vr_strlcpy(out_guest, host_path, VR_PATH_MAX);
        return 0;
    }
    if (hlen >= g_cfg.rootfs_len &&
        memcmp(host_path, g_cfg.rootfs, g_cfg.rootfs_len) == 0 &&
        (host_path[g_cfg.rootfs_len] == '\0' || host_path[g_cfg.rootfs_len] == '/')) {
        const char *tail = host_path + g_cfg.rootfs_len;
        vr_strlcpy(out_guest, *tail ? tail : "/", VR_PATH_MAX);
        return 0;
    }

    vr_strlcpy(out_guest, host_path, VR_PATH_MAX);
    return 0;
}

bool vr_guest_is_readonly(const char *guest_canon) {
    if (!guest_canon || guest_canon[0] != '/')
        return false;
    size_t glen = vr_strlen(guest_canon);
    for (uint16_t i = 0; i < g_cfg.nbinds; i++) {
        const struct vr_bind *b = &g_cfg.binds[i];
        if (b->guest_len == 1)
            return b->readonly;
        if (glen >= b->guest_len &&
            memcmp(guest_canon, b->guest, b->guest_len) == 0 &&
            (guest_canon[b->guest_len] == '\0' || guest_canon[b->guest_len] == '/'))
            return b->readonly;
    }
    return false;
}

bool vr_host_is_under_shm_or_tmp(const char *host_path) {
    size_t slen = vr_strlen(g_cfg.shm_host);
    if (slen > 1 && vr_strncmp(host_path, g_cfg.shm_host, slen) == 0 &&
        (host_path[slen] == '\0' || host_path[slen] == '/'))
        return true;
    size_t rlen = g_cfg.rootfs_len == 1 ? 0 : g_cfg.rootfs_len;
    if (rlen == 0)
        return vr_strncmp(host_path, "/tmp", 4) == 0 && (host_path[4] == '\0' || host_path[4] == '/');
    return vr_strncmp(host_path, g_cfg.rootfs, rlen) == 0 &&
           vr_strncmp(host_path + rlen, "/tmp", 4) == 0 &&
           (host_path[rlen + 4] == '\0' || host_path[rlen + 4] == '/');
}

static void pop_guest_component(char *guest, size_t *glen) {
    size_t n = *glen;
    if (n <= 1)
        return;
    while (n > 1 && guest[n - 1] != '/')
        n--;
    if (n > 1)
        n--;
    guest[n] = '\0';
    *glen = n;
}

static int get_base_guest(int dirfd, char base_guest[VR_PATH_MAX], char scratch_host[VR_PATH_MAX]) {
    if (dirfd == AT_FDCWD) {
        long r = VR_SYS2(__NR_getcwd, scratch_host, VR_PATH_MAX);
        if (r < 0)
            return (int)r;
        vr_detranslate_path(scratch_host, base_guest);
        if (base_guest[0] != '/')
            vr_strlcpy(base_guest, "/", VR_PATH_MAX);
        return 0;
    }
    if (dirfd < 0)
        return -EBADF;
    char fdlink[64];
    vr_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", dirfd);
    ssize_t rl = sys_readlinkat(AT_FDCWD, fdlink, scratch_host, VR_PATH_MAX - 1);
    if (rl < 0)
        return -EBADF;
    scratch_host[rl] = '\0';
    vr_detranslate_path(scratch_host, base_guest);
    if (base_guest[0] != '/')
        vr_strlcpy(base_guest, "/", VR_PATH_MAX);
    return 0;
}

static int resolve_l2s_backing(const char *l2s_target, char host_out[VR_PATH_MAX],
                               char interm_buf[VR_PATH_MAX], char link_buf[VR_PATH_MAX]) {
    const char *marker = "/.l2s/.l2s.";
    const char *p = NULL;
    for (const char *s = l2s_target; *s; s++) {
        if (vr_strncmp(s, marker, 11) == 0)
            p = s + 6;
    }
    if (!p && vr_strncmp(l2s_target, ".l2s.", 5) == 0)
        p = l2s_target;
    if (!p && g_cfg.l2s_len > 0 &&
        vr_strncmp(l2s_target, g_cfg.l2s_dir, g_cfg.l2s_len) == 0 &&
        l2s_target[g_cfg.l2s_len] == '/')
        p = l2s_target + g_cfg.l2s_len + 1;
    if (!p)
        return -EINVAL;

    vr_snprintf(interm_buf, VR_PATH_MAX, "%s/%s", g_cfg.l2s_dir, p);
    ssize_t rl = sys_readlinkat(AT_FDCWD, interm_buf, link_buf, VR_PATH_MAX - 1);
    if (rl > 0) {
        link_buf[rl] = '\0';
        const char *slash = vr_strrchr(link_buf, '/');
        const char *bname = slash ? slash + 1 : link_buf;
        vr_snprintf(host_out, VR_PATH_MAX, "%s/%s", g_cfg.l2s_dir, bname);
        return 0;
    }
    vr_strlcpy(host_out, interm_buf, VR_PATH_MAX);
    return 0;
}

static bool is_simple_clean_path(const char *s, size_t *len_out, size_t *last_slash_out) {
    if (s[0] != '/')
        return false;
    size_t last_slash = 0;
    size_t i = 0;
    for (; s[i]; i++) {
        if (s[i] == '/') {
            if (s[i + 1] == '/' || s[i + 1] == '\0')
                return false;
            if (s[i + 1] == '.' &&
                (s[i + 2] == '/' || s[i + 2] == '\0' ||
                 (s[i + 2] == '.' && (s[i + 3] == '/' || s[i + 3] == '\0'))))
                return false;
            last_slash = i;
        }
    }
    if (i <= 1 || i >= VR_PATH_MAX)
        return false;
    *len_out = i;
    *last_slash_out = last_slash;
    return true;
}

int vr_translate_path(int dirfd, const char *guest_in, enum vr_resolve_mode mode,
                      char out_host[VR_PATH_MAX], char out_guest[VR_PATH_MAX]) {
    if (!guest_in)
        return -EFAULT;
    if (guest_in[0] == '\0')
        return -ENOENT;

    size_t in_len = vr_strnlen(guest_in, VR_PATH_MAX);
    if (in_len >= VR_PATH_MAX)
        return -ENAMETOOLONG;

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;

    char *cur_guest   = ar->buf[0];
    char *pending     = ar->buf[1];
    char *cur_host    = ar->buf[2];
    char *link_target = ar->buf[3];
    char *spliced     = ar->buf[4];
    char *aux_buf     = ar->buf[5];
    char *gtmp        = ar->small[0];
    char *htmp        = ar->small[1];
    char *comp        = ar->small[2];

    #define RET(code) do { int _rc = (code); vr_arena_release(ar); return _rc; } while (0)

    /* Fast path: absolute clean path hitting root or lock-free seqlock dircache */
    size_t clean_len = 0, last_slash = 0;
    if (is_simple_clean_path(guest_in, &clean_len, &last_slash)) {
        size_t ph_len = 0;
        bool parent_ok = false;

        if (last_slash == 0) {
            if (!has_descendant_bind_or_special(guest_in, clean_len)) {
                if (g_cfg.rootfs_len == 1) {
                    cur_host[0] = '\0';
                    ph_len = 0;
                } else {
                    memcpy(cur_host, g_cfg.rootfs, g_cfg.rootfs_len);
                    cur_host[g_cfg.rootfs_len] = '\0';
                    ph_len = g_cfg.rootfs_len;
                }
                parent_ok = true;
            }
        } else {
            parent_ok = dircache_lookup(guest_in, last_slash, gtmp, htmp, cur_host, &ph_len);
        }

        if (parent_ok) {
            const char *leaf = guest_in + last_slash + 1;
            size_t leaf_len = clean_len - (last_slash + 1);
            if (ph_len + 1 + leaf_len < VR_PATH_MAX) {
                memcpy(out_host, cur_host, ph_len);
                out_host[ph_len] = '/';
                memcpy(out_host + ph_len + 1, leaf, leaf_len + 1);

                if (mode == VR_RES_NOFOLLOW || mode == VR_RES_CREATE) {
                    if (out_guest)
                        memcpy(out_guest, guest_in, clean_len + 1);
                    RET(0);
                }

                ssize_t rl = sys_readlinkat(AT_FDCWD, out_host, link_target, VR_PATH_MAX - 1);
                if (rl == -ENOENT && mode == VR_RES_FOLLOW)
                    RET(-ENOENT);
                if (rl == -EINVAL || rl == -ENOENT || rl == -EACCES) {
                    if (out_guest)
                        memcpy(out_guest, guest_in, clean_len + 1);
                    RET(0);
                }
                if (rl > 0) {
                    link_target[rl] = '\0';
                    if (g_cfg.enable_l2s && vr_is_l2s_target(link_target)) {
                        resolve_l2s_backing(link_target, out_host, spliced, aux_buf);
                        if (out_guest)
                            memcpy(out_guest, guest_in, clean_len + 1);
                        RET(0);
                    }
                }
            }
        }
    }

    size_t cur_glen = 1;
    if (guest_in[0] == '/') {
        cur_guest[0] = '/';
        cur_guest[1] = '\0';
    } else {
        int rc = get_base_guest(dirfd, cur_guest, aux_buf);
        if (rc < 0)
            RET(rc);
        cur_glen = vr_strlen(cur_guest);
    }

    bool orig_trailing_slash = (guest_in[in_len - 1] == '/');
    vr_strlcpy(pending, guest_in, VR_PATH_MAX);
    size_t p_pos = 0;
    int symlinks = 0;

    for (;;) {
        while (pending[p_pos] == '/')
            p_pos++;
        if (pending[p_pos] == '\0')
            break;

        size_t c_start = p_pos;
        while (pending[p_pos] && pending[p_pos] != '/')
            p_pos++;
        size_t c_len = p_pos - c_start;
        if (c_len > VR_NAME_MAX)
            RET(-ENAMETOOLONG);

        memcpy(comp, pending + c_start, c_len);
        comp[c_len] = '\0';

        size_t next_pos = p_pos;
        while (pending[next_pos] == '/')
            next_pos++;
        bool is_last = (pending[next_pos] == '\0');
        bool step_trailing_slash = (pending[p_pos] == '/') && (is_last ? orig_trailing_slash : true);
        p_pos = next_pos;

        if (comp[0] == '.' && comp[1] == '\0')
            continue;
        if (comp[0] == '.' && comp[1] == '.' && comp[2] == '\0') {
            pop_guest_component(cur_guest, &cur_glen);
            continue;
        }

        size_t prev_glen = cur_glen;
        if (cur_glen == 1) {
            if (1 + c_len >= VR_PATH_MAX)
                RET(-ENAMETOOLONG);
            memcpy(cur_guest + 1, comp, c_len + 1);
            cur_glen = 1 + c_len;
        } else {
            if (cur_glen + 1 + c_len >= VR_PATH_MAX)
                RET(-ENAMETOOLONG);
            cur_guest[cur_glen] = '/';
            memcpy(cur_guest + cur_glen + 1, comp, c_len + 1);
            cur_glen += 1 + c_len;
        }

        if (g_cfg.enable_proc && vr_strncmp(cur_guest, "/proc/", 6) == 0) {
            if (vr_strcmp(cur_guest, "/proc/self") == 0) {
                cur_glen = (size_t)vr_snprintf(cur_guest, VR_PATH_MAX, "/proc/%d", sys_getpid());
                continue;
            }
            if (vr_strcmp(cur_guest, "/proc/thread-self") == 0) {
                cur_glen = (size_t)vr_snprintf(cur_guest, VR_PATH_MAX,
                                               "/proc/%d/task/%d", sys_getpid(), sys_gettid());
                continue;
            }
            char self_prefix[32];
            int sp_len = vr_snprintf(self_prefix, sizeof(self_prefix), "/proc/%d/", sys_getpid());
            if (vr_strncmp(cur_guest, self_prefix, (size_t)sp_len) == 0) {
                const char *sub = cur_guest + sp_len;
                if (vr_strcmp(sub, "root") == 0) {
                    if (!is_last || mode == VR_RES_FOLLOW || mode == VR_RES_FOLLOW_CREAT || step_trailing_slash) {
                        cur_guest[0] = '/';
                        cur_guest[1] = '\0';
                        cur_glen = 1;
                        continue;
                    }
                } else if (vr_strcmp(sub, "cwd") == 0) {
                    if (!is_last || mode == VR_RES_FOLLOW || mode == VR_RES_FOLLOW_CREAT || step_trailing_slash) {
                        get_base_guest(AT_FDCWD, cur_guest, aux_buf);
                        cur_glen = vr_strlen(cur_guest);
                        continue;
                    }
                } else if (vr_strcmp(sub, "exe") == 0) {
                    if (is_last && mode == VR_RES_NOFOLLOW && !step_trailing_slash) {
                        vr_strlcpy(out_host, cur_guest, VR_PATH_MAX);
                        if (out_guest) vr_strlcpy(out_guest, cur_guest, VR_PATH_MAX);
                        RET(0);
                    }
                    if (is_last) {
                        vr_strlcpy(out_host, g_proc.host_exe, VR_PATH_MAX);
                        if (out_guest) vr_strlcpy(out_guest, g_proc.guest_exe, VR_PATH_MAX);
                        RET(0);
                    }
                } else if (vr_strncmp(sub, "fd/", 3) == 0 && vr_strchr(sub + 3, '/') == NULL) {
                    if (is_last) {
                        vr_strlcpy(out_host, cur_guest, VR_PATH_MAX);
                        if (out_guest) vr_strlcpy(out_guest, cur_guest, VR_PATH_MAX);
                        RET(0);
                    }
                    ssize_t fl = sys_readlinkat(AT_FDCWD, cur_guest, aux_buf, VR_PATH_MAX - 1);
                    if (fl > 0) {
                        aux_buf[fl] = '\0';
                        vr_detranslate_path(aux_buf, cur_guest);
                        cur_glen = vr_strlen(cur_guest);
                        continue;
                    }
                }
            }
        }

        int mrc = map_guest_to_host(cur_guest, cur_host);
        if (mrc < 0)
            RET(mrc);

        bool deref = !is_last || (mode == VR_RES_FOLLOW) || (mode == VR_RES_FOLLOW_CREAT) || step_trailing_slash;
        ssize_t rl = sys_readlinkat(AT_FDCWD, cur_host, link_target, VR_PATH_MAX - 1);

        if (rl == -EINVAL) {
            if (!is_last) {
                struct vr_stat dst;
                if (sys_newfstatat(AT_FDCWD, cur_host, &dst, AT_SYMLINK_NOFOLLOW) == 0) {
                    if (!S_ISDIR(dst.st_mode))
                        RET(-ENOTDIR);
                    dircache_insert(cur_guest, cur_glen, cur_host, vr_strlen(cur_host));
                }
            }
            continue;
        }

        if (rl < 0) {
            if (!is_last)
                RET((int)rl);
            if (rl == -ENOENT && mode == VR_RES_FOLLOW && vr_strncmp(cur_guest, "/proc/", 6) != 0)
                RET(-ENOENT);
            break;
        }

        link_target[rl] = '\0';

        if (g_cfg.enable_l2s && vr_is_l2s_target(link_target)) {
            if (!is_last || step_trailing_slash)
                RET(-ENOTDIR);
            if (mode == VR_RES_FOLLOW || mode == VR_RES_FOLLOW_CREAT)
                resolve_l2s_backing(link_target, cur_host, spliced, aux_buf);
            break;
        }

        if (!deref)
            break;
        if (++symlinks > VR_MAX_SYMLINKS)
            RET(-ELOOP);

        if (link_target[0] == '/') {
            cur_guest[0] = '/';
            cur_guest[1] = '\0';
            cur_glen = 1;
        } else {
            cur_guest[prev_glen] = '\0';
            cur_glen = prev_glen;
        }

        size_t rem_len = vr_strlen(pending + p_pos);
        size_t lt_len  = (size_t)rl;
        if (rem_len == 0) {
            if (lt_len >= VR_PATH_MAX)
                RET(-ENAMETOOLONG);
            memcpy(pending, link_target, lt_len + 1);
            p_pos = 0;
        } else {
            if (lt_len + 1 + rem_len >= VR_PATH_MAX)
                RET(-ENAMETOOLONG);
            memcpy(spliced, link_target, lt_len);
            spliced[lt_len] = '/';
            memcpy(spliced + lt_len + 1, pending + p_pos, rem_len + 1);
            memcpy(pending, spliced, lt_len + 1 + rem_len + 1);
            p_pos = 0;
        }
    }

    if (map_guest_to_host(cur_guest, cur_host) < 0)
        RET(-ENAMETOOLONG);

    if (g_cfg.enable_l2s && (mode == VR_RES_FOLLOW || mode == VR_RES_FOLLOW_CREAT)) {
        ssize_t rl = sys_readlinkat(AT_FDCWD, cur_host, link_target, VR_PATH_MAX - 1);
        if (rl > 0) {
            link_target[rl] = '\0';
            if (vr_is_l2s_target(link_target))
                resolve_l2s_backing(link_target, cur_host, spliced, aux_buf);
        }
    }

    vr_strlcpy(out_host, cur_host, VR_PATH_MAX);
    if (orig_trailing_slash) {
        size_t hl = vr_strlen(out_host);
        if (hl > 1 && hl + 1 < VR_PATH_MAX && out_host[hl - 1] != '/') {
            out_host[hl]     = '/';
            out_host[hl + 1] = '\0';
        }
    }
    if (out_guest)
        vr_strlcpy(out_guest, cur_guest, VR_PATH_MAX);
    RET(0);
    #undef RET
}

long vr_retry_with_dac_override(const char *host_path, bool is_dir_op,
                                long (*op)(const char *path, void *ctx), void *ctx) {
    long r = op(host_path, ctx);
    if (r != -EACCES || g_cfg.id_mode == VR_ID_NONE)
        return r;
    struct vr_cred cr = vr_get_current_cred();
    if (cr.euid != 0)
        return r;

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return r;
    char *parent = ar->buf[0];
    vr_strlcpy(parent, host_path, VR_PATH_MAX);
    char *slash = vr_strrchr(parent, '/');
    bool restored_parent = false;
    mode_t old_parent_mode = 0;

    if (slash && slash != parent) {
        *slash = '\0';
        struct vr_stat pst;
        if (sys_newfstatat(AT_FDCWD, parent, &pst, AT_SYMLINK_NOFOLLOW) == 0 &&
            pst.st_uid == g_cfg.host_uid && (pst.st_mode & 0700) != 0700) {
            old_parent_mode = pst.st_mode & 07777;
            if (VR_SYS4(__NR_fchmodat, AT_FDCWD, parent, old_parent_mode | 0700, 0) == 0)
                restored_parent = true;
        }
    }

    bool restored_target = false;
    mode_t old_target_mode = 0;
    if (!is_dir_op) {
        struct vr_stat tst;
        if (sys_newfstatat(AT_FDCWD, host_path, &tst, AT_SYMLINK_NOFOLLOW) == 0 &&
            !S_ISLNK(tst.st_mode) && tst.st_uid == g_cfg.host_uid &&
            (tst.st_mode & 0600) != 0600) {
            old_target_mode = tst.st_mode & 07777;
            if (VR_SYS4(__NR_fchmodat, AT_FDCWD, host_path, old_target_mode | 0600, 0) == 0)
                restored_target = true;
        }
    }

    r = op(host_path, ctx);

    if (restored_target)
        VR_SYS4(__NR_fchmodat, AT_FDCWD, host_path, old_target_mode, 0);
    if (restored_parent)
        VR_SYS4(__NR_fchmodat, AT_FDCWD, parent, old_parent_mode, 0);
    vr_arena_release(ar);
    return r;
}
