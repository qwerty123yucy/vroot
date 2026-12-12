/* src/l2s.c — Two-stage .l2s hardlink emulation (all working buffers from
 * vr_arena_acquire so every function frame stays < 512 bytes).
 */
#include "vroot.h"

static volatile uint32_t g_l2s_seq = 1;
static vr_spinlock_t     g_l2s_lock;

bool vr_is_l2s_target(const char *link_target) {
    if (!g_cfg.enable_l2s || !link_target)
        return false;
    for (const char *s = link_target; *s; s++) {
        if (vr_strncmp(s, "/.l2s/.l2s.", 11) == 0)
            return true;
    }
    if (g_cfg.l2s_len > 0 &&
        vr_strncmp(link_target, g_cfg.l2s_dir, g_cfg.l2s_len) == 0 &&
        link_target[g_cfg.l2s_len] == '/' &&
        vr_strncmp(link_target + g_cfg.l2s_len + 1, ".l2s.", 5) == 0) {
        return true;
    }
    return false;
}

static int inspect_l2s_chain(const char *link_target,
                             char interm_host[VR_PATH_MAX],
                             char backing_host[VR_PATH_MAX],
                             char btarget_scratch[VR_PATH_MAX],
                             uint32_t *nlink_out) {
    const char *stem = NULL;
    for (const char *s = link_target; *s; s++) {
        if (vr_strncmp(s, "/.l2s/.l2s.", 11) == 0)
            stem = s + 6;
    }
    if (!stem && g_cfg.l2s_len > 0 &&
        vr_strncmp(link_target, g_cfg.l2s_dir, g_cfg.l2s_len) == 0 &&
        link_target[g_cfg.l2s_len] == '/') {
        stem = link_target + g_cfg.l2s_len + 1;
    }
    if (!stem)
        return -EINVAL;

    vr_snprintf(interm_host, VR_PATH_MAX, "%s/%s", g_cfg.l2s_dir, stem);

    ssize_t rl = sys_readlinkat(AT_FDCWD, interm_host, btarget_scratch, VR_PATH_MAX - 1);
    if (rl <= 0)
        return -ENOENT;
    btarget_scratch[rl] = '\0';

    const char *slash = vr_strrchr(btarget_scratch, '/');
    const char *bname = slash ? slash + 1 : btarget_scratch;
    vr_snprintf(backing_host, VR_PATH_MAX, "%s/%s", g_cfg.l2s_dir, bname);

    size_t blen = vr_strlen(bname);
    uint32_t count = 1;
    if (blen > 5 && bname[blen - 5] == '.') {
        const char *end = NULL;
        long c = vr_parse_long(bname + blen - 4, 10, &end);
        if (end && *end == '\0' && c >= 1)
            count = (uint32_t)c;
    }
    if (nlink_out)
        *nlink_out = count;
    return 0;
}

/* nlink encoded in an l2s backing file name ("<l2s_dir>/<name>.NNNN"), or 0. */
static uint32_t l2s_backing_name_nlink(const char *host_path) {
    if (vr_strncmp(host_path, g_cfg.l2s_dir, g_cfg.l2s_len) != 0 ||
        host_path[g_cfg.l2s_len] != '/')
        return 0;
    size_t hlen = vr_strlen(host_path);
    if (hlen <= 5 || host_path[hlen - 5] != '.')
        return 0;
    const char *end = NULL;
    long c = vr_parse_long(host_path + hlen - 4, 10, &end);
    return (end && *end == '\0' && c >= 1) ? (uint32_t)c : 0;
}

/* Both fixups receive a no-follow stat of host_path, so only a symlink result can
 * be an l2s link; other results need just the backing-name check. */
int vr_l2s_stat_fixup(const char *host_path, struct vr_stat *st) {
    if (!g_cfg.enable_l2s)
        return 0;
    uint32_t nlink = 0;
    if (!S_ISLNK(st->st_mode)) {
        if ((nlink = l2s_backing_name_nlink(host_path)) != 0)
            st->st_nlink = nlink;
        return 0;
    }
    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return 0;

    char *lt = ar->buf[0], *interm = ar->buf[1], *backing = ar->buf[2], *scr = ar->buf[3];
    ssize_t rl = sys_readlinkat(AT_FDCWD, host_path, lt, VR_PATH_MAX - 1);
    if (rl <= 0) {
        if ((nlink = l2s_backing_name_nlink(host_path)) != 0)
            st->st_nlink = nlink;
        vr_arena_release(ar);
        return 0;
    }
    lt[rl] = '\0';
    nlink = 1;
    if (vr_is_l2s_target(lt) && inspect_l2s_chain(lt, interm, backing, scr, &nlink) == 0) {
        if (sys_newfstatat(AT_FDCWD, backing, st, AT_SYMLINK_NOFOLLOW) == 0)
            st->st_nlink = nlink;
    }
    vr_arena_release(ar);
    return 0;
}

int vr_l2s_statx_fixup(const char *host_path, unsigned int mask, struct vr_statx *stx) {
    if (!g_cfg.enable_l2s)
        return 0;
    uint32_t nlink = 0;
    if ((stx->stx_mask & STATX_TYPE) && !S_ISLNK(stx->stx_mode)) {
        if ((nlink = l2s_backing_name_nlink(host_path)) != 0)
            stx->stx_nlink = nlink;
        return 0;
    }
    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return 0;

    char *lt = ar->buf[0], *interm = ar->buf[1], *backing = ar->buf[2], *scr = ar->buf[3];
    ssize_t rl = sys_readlinkat(AT_FDCWD, host_path, lt, VR_PATH_MAX - 1);
    if (rl <= 0) {
        if ((nlink = l2s_backing_name_nlink(host_path)) != 0)
            stx->stx_nlink = nlink;
        vr_arena_release(ar);
        return 0;
    }
    lt[rl] = '\0';
    nlink = 1;
    if (vr_is_l2s_target(lt) && inspect_l2s_chain(lt, interm, backing, scr, &nlink) == 0) {
        if (VR_SYS5(__NR_statx, AT_FDCWD, backing, AT_SYMLINK_NOFOLLOW, mask | 0x7ffU, stx) == 0)
            stx->stx_nlink = nlink;
    }
    vr_arena_release(ar);
    return 0;
}

static int atomic_update_symlink(const char *interm, const char *new_backing, char tmp_link[VR_PATH_MAX]) {
    uint32_t id = __atomic_add_fetch(&g_l2s_seq, 1u, __ATOMIC_RELAXED);
    vr_snprintf(tmp_link, VR_PATH_MAX, "%s.tmp.%d.%u", interm, sys_gettid(), id);
    VR_SYS3(__NR_unlinkat, AT_FDCWD, tmp_link, 0);
    long r = VR_SYS3(__NR_symlinkat, new_backing, AT_FDCWD, tmp_link);
    if (r < 0)
        return (int)r;
    r = VR_SYS4(__NR_renameat, AT_FDCWD, tmp_link, AT_FDCWD, interm);
    if (r < 0)
        VR_SYS3(__NR_unlinkat, AT_FDCWD, tmp_link, 0);
    return (int)r;
}

long vr_l2s_linkat(const char *old_host, const char *new_host) {
    struct vr_stat dst_st;
    if (sys_newfstatat(AT_FDCWD, new_host, &dst_st, AT_SYMLINK_NOFOLLOW) == 0)
        return -EEXIST;

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;

    char *lt = ar->buf[0], *interm = ar->buf[1], *old_backing = ar->buf[2];
    char *new_backing = ar->buf[3], *scr = ar->buf[4];

    vr_sigset_t saved_mask = vr_spin_lock_irqsave(&g_l2s_lock);
    ssize_t rl = sys_readlinkat(AT_FDCWD, old_host, lt, VR_PATH_MAX - 1);

    if (rl > 0) {
        lt[rl] = '\0';
        if (vr_is_l2s_target(lt)) {
            uint32_t count = 1;
            if (inspect_l2s_chain(lt, interm, old_backing, scr, &count) < 0) {
                vr_spin_unlock_irqrestore(&g_l2s_lock, saved_mask);
                vr_arena_release(ar);
                return -ENOENT;
            }
            if (count >= 9999) {
                vr_spin_unlock_irqrestore(&g_l2s_lock, saved_mask);
                vr_arena_release(ar);
                return -EMLINK;
            }
            vr_snprintf(new_backing, VR_PATH_MAX, "%s.%04u", interm, count + 1);
            long rc = VR_SYS4(__NR_renameat, AT_FDCWD, old_backing, AT_FDCWD, new_backing);
            if (rc < 0) {
                vr_spin_unlock_irqrestore(&g_l2s_lock, saved_mask);
                vr_arena_release(ar);
                return rc;
            }
            atomic_update_symlink(interm, new_backing, scr);
            rc = VR_SYS3(__NR_symlinkat, interm, AT_FDCWD, new_host);
            if (rc < 0) {
                VR_SYS4(__NR_renameat, AT_FDCWD, new_backing, AT_FDCWD, old_backing);
                atomic_update_symlink(interm, old_backing, scr);
            }
            vr_spin_unlock_irqrestore(&g_l2s_lock, saved_mask);
            vr_arena_release(ar);
            return rc;
        }
    }

    struct vr_stat ost;
    long sr = sys_newfstatat(AT_FDCWD, old_host, &ost, AT_SYMLINK_NOFOLLOW);
    if (sr < 0 || S_ISDIR(ost.st_mode)) {
        vr_spin_unlock_irqrestore(&g_l2s_lock, saved_mask);
        vr_arena_release(ar);
        return sr < 0 ? sr : -EPERM;
    }

    const char *slash = vr_strrchr(old_host, '/');
    const char *bname = slash ? slash + 1 : old_host;
    char short_name[128];
    vr_strlcpy(short_name, bname, sizeof(short_name));

    for (uint32_t attempt = 1; attempt < 10000; attempt++) {
        uint32_t seq = __atomic_add_fetch(&g_l2s_seq, 1u, __ATOMIC_RELAXED);
        uint32_t tag = ((uint32_t)sys_getpid() * 31u + seq + attempt) % 10000u;
        vr_snprintf(interm, VR_PATH_MAX, "%s/.l2s.%s%04u", g_cfg.l2s_dir, short_name, tag);
        struct vr_stat chk;
        if (sys_newfstatat(AT_FDCWD, interm, &chk, AT_SYMLINK_NOFOLLOW) == -ENOENT)
            break;
    }
    vr_snprintf(new_backing, VR_PATH_MAX, "%s.0002", interm);

    long rc = VR_SYS4(__NR_renameat, AT_FDCWD, old_host, AT_FDCWD, new_backing);
    if (rc == 0) {
        rc = VR_SYS3(__NR_symlinkat, new_backing, AT_FDCWD, interm);
        if (rc < 0) {
            VR_SYS4(__NR_renameat, AT_FDCWD, new_backing, AT_FDCWD, old_host);
        } else {
            rc = VR_SYS3(__NR_symlinkat, interm, AT_FDCWD, old_host);
            if (rc < 0) {
                VR_SYS3(__NR_unlinkat, AT_FDCWD, interm, 0);
                VR_SYS4(__NR_renameat, AT_FDCWD, new_backing, AT_FDCWD, old_host);
            } else {
                rc = VR_SYS3(__NR_symlinkat, interm, AT_FDCWD, new_host);
                if (rc < 0) {
                    VR_SYS3(__NR_unlinkat, AT_FDCWD, old_host, 0);
                    VR_SYS3(__NR_unlinkat, AT_FDCWD, interm, 0);
                    VR_SYS4(__NR_renameat, AT_FDCWD, new_backing, AT_FDCWD, old_host);
                }
            }
        }
    }

    vr_spin_unlock_irqrestore(&g_l2s_lock, saved_mask);
    vr_arena_release(ar);
    return rc;
}

void vr_l2s_pre_unlink(const char *host_path, char saved_interm[VR_PATH_MAX]) {
    saved_interm[0] = '\0';
    if (!g_cfg.enable_l2s)
        return;
    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return;
    ssize_t rl = sys_readlinkat(AT_FDCWD, host_path, ar->buf[0], VR_PATH_MAX - 1);
    if (rl > 0) {
        ar->buf[0][rl] = '\0';
        if (vr_is_l2s_target(ar->buf[0]))
            inspect_l2s_chain(ar->buf[0], saved_interm, ar->buf[1], ar->buf[2], NULL);
    }
    vr_arena_release(ar);
}

void vr_l2s_post_unlink(const char saved_interm[VR_PATH_MAX]) {
    if (!g_cfg.enable_l2s || saved_interm[0] == '\0')
        return;
    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return;

    char *btarget = ar->buf[0], *old_backing = ar->buf[1], *new_backing = ar->buf[2], *scr = ar->buf[3];
    vr_sigset_t saved_mask = vr_spin_lock_irqsave(&g_l2s_lock);
    ssize_t rl = sys_readlinkat(AT_FDCWD, saved_interm, btarget, VR_PATH_MAX - 1);
    if (rl > 0) {
        btarget[rl] = '\0';
        const char *slash = vr_strrchr(btarget, '/');
        const char *bname = slash ? slash + 1 : btarget;
        vr_snprintf(old_backing, VR_PATH_MAX, "%s/%s", g_cfg.l2s_dir, bname);

        size_t blen = vr_strlen(bname);
        uint32_t count = 1;
        if (blen > 5 && bname[blen - 5] == '.') {
            const char *end = NULL;
            long c = vr_parse_long(bname + blen - 4, 10, &end);
            if (end && *end == '\0' && c >= 1)
                count = (uint32_t)c;
        }
        if (count <= 1) {
            VR_SYS3(__NR_unlinkat, AT_FDCWD, saved_interm, 0);
            VR_SYS3(__NR_unlinkat, AT_FDCWD, old_backing, 0);
        } else {
            vr_snprintf(new_backing, VR_PATH_MAX, "%s.%04u", saved_interm, count - 1);
            if (VR_SYS4(__NR_renameat, AT_FDCWD, old_backing, AT_FDCWD, new_backing) == 0)
                atomic_update_symlink(saved_interm, new_backing, scr);
        }
    }
    vr_spin_unlock_irqrestore(&g_l2s_lock, saved_mask);
    vr_arena_release(ar);
}
