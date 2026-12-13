/* src/trap.c — SIGSYS (SECCOMP_RET_TRAP) signal handler & syscall dispatcher.
 */
#include "vroot.h"

/* Small per-PID credential override table so vfork() children mutating uid/gid
 * before execve never clobber the parent's credentials in shared CLONE_VM memory.
 */
struct vfork_cred_slot {
    volatile pid_t pid;
    struct vr_cred cred;
};
static struct vfork_cred_slot g_vf_creds[16];

void vr_proc_arm_dontfork(void) {
    size_t pgsz = g_proc.page_size ? g_proc.page_size : 4096;
    void *target = (void *)((uintptr_t)__vr_image_start - pgsz);
    void *p = sys_mmap(target, pgsz, PROT_READ,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == (void *)(intptr_t)-EEXIST) {
        p = target;
    } else if (vr_mmap_failed(p)) {
        p = sys_mmap(target, pgsz, PROT_READ,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (vr_mmap_failed(p))
            p = sys_mmap(NULL, pgsz, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    if (!vr_mmap_failed(p)) {
        VR_SYS3(__NR_madvise, p, pgsz, MADV_DONTFORK);
        g_proc.dontfork_page = p;
    }
}

/* Exact kernel-backed distinction between pthread, fork, and vfork (CLONE_VM):
 *   - Same PID as init_pid: main thread or pthread (not vfork).
 *   - Different PID + dontfork_page unmapped (msync == -ENOMEM): real fork()
 *     child with its own private mm_struct -> adopt new init_pid & re-arm!
 *   - Different PID + dontfork_page still mapped (msync == 0): true CLONE_VM
 *     vfork() child sharing parent's address space!
 */
bool vr_in_vfork_child(void) {
    pid_t pid = sys_getpid();
    pid_t cur_init = __atomic_load_n(&g_proc.init_pid, __ATOMIC_ACQUIRE);
    if (pid == cur_init)
        return false;

    size_t pgsz = g_proc.page_size ? g_proc.page_size : 4096;
    if (g_proc.dontfork_page &&
        VR_SYS3(__NR_msync, g_proc.dontfork_page, pgsz, MS_ASYNC) == -ENOMEM) {
        /* Private mm_struct after fork(): promote this process */
        vr_proc_arm_dontfork();
        __atomic_store_n(&g_proc.init_pid, pid, __ATOMIC_RELEASE);
        return false;
    }
    return true;
}

struct vr_cred vr_get_current_cred(void) {
    if (__atomic_load_n(&g_proc.has_vf_cred, __ATOMIC_ACQUIRE) != 0 && vr_in_vfork_child()) {
        pid_t pid = sys_getpid();
        for (int i = 0; i < 16; i++) {
            if (__atomic_load_n(&g_vf_creds[i].pid, __ATOMIC_ACQUIRE) == pid)
                return g_vf_creds[i].cred;
        }
    }
    struct vr_cred out;
    for (;;) {
        uint32_t s1 = __atomic_load_n(&g_proc.cred_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1u) {
            __asm__ volatile("yield" ::: "memory");
            continue;
        }
        out = g_proc.cred;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(&g_proc.cred_seq, __ATOMIC_RELAXED);
        if (s1 == s2)
            return out;
    }
}

static void set_current_cred(const struct vr_cred *nc) {
    if (vr_in_vfork_child()) {
        pid_t pid = sys_getpid();
        vr_sigset_t saved_mask = vr_spin_lock_irqsave(&g_proc.cred_lock);
        int free_idx = 0;
        for (int i = 0; i < 16; i++) {
            if (g_vf_creds[i].pid == pid) {
                g_vf_creds[i].cred = *nc;
                vr_spin_unlock_irqrestore(&g_proc.cred_lock, saved_mask);
                return;
            }
            if (g_vf_creds[i].pid == 0 || VR_SYS2(__NR_kill, g_vf_creds[i].pid, 0) == -ESRCH)
                free_idx = i;
        }
        g_vf_creds[free_idx].cred = *nc;
        __atomic_store_n(&g_vf_creds[free_idx].pid, pid, __ATOMIC_RELEASE);
        __atomic_store_n(&g_proc.has_vf_cred, 1u, __ATOMIC_RELEASE);
        vr_spin_unlock_irqrestore(&g_proc.cred_lock, saved_mask);
        return;
    }

    vr_sigset_t saved_mask = vr_spin_lock_irqsave(&g_proc.cred_lock);
    uint32_t s = g_proc.cred_seq;
    __atomic_store_n(&g_proc.cred_seq, s + 1u, __ATOMIC_RELEASE);
    g_proc.cred = *nc;
    __atomic_store_n(&g_proc.cred_seq, s + 2u, __ATOMIC_RELEASE);
    vr_spin_unlock_irqrestore(&g_proc.cred_lock, saved_mask);
}

static void spoof_stat_ids(struct vr_stat *st) {
    if (g_cfg.id_mode == VR_ID_NONE)
        return;
    if (st->st_uid == g_cfg.host_uid)
        st->st_uid = 0;
    if (st->st_gid == g_cfg.host_gid)
        st->st_gid = 0;
}

static void spoof_statx_ids(struct vr_statx *stx) {
    if (g_cfg.id_mode == VR_ID_NONE)
        return;
    if (stx->stx_uid == g_cfg.host_uid)
        stx->stx_uid = 0;
    if (stx->stx_gid == g_cfg.host_gid)
        stx->stx_gid = 0;
}

/* DAC_OVERRIDE callback wrappers */
struct open_ctx { int flags; mode_t mode; };
static long cb_openat(const char *path, void * arg) {
    struct open_ctx *c = (struct open_ctx *)arg;
    return sys_openat(AT_FDCWD, path, c->flags, c->mode);
}

struct unlink_ctx { int flags; };
static long cb_unlinkat(const char *path, void *arg) {
    struct unlink_ctx *c = (struct unlink_ctx *)arg;
    return VR_SYS3(__NR_unlinkat, AT_FDCWD, path, c->flags);
}

static bool is_plain_leaf_name(const char *s) {
    if (!s || s[0] == '\0' || s[0] == '/')
        return false;
    if (s[0] == '.' && (s[1] == '\0' || (s[1] == '.' && s[2] == '\0')))
        return false;
    for (const char *p = s; *p; p++) {
        if (*p == '/')
            return false;
    }
    if (vr_strcmp(s, "proc") == 0 || vr_strcmp(s, "dev") == 0 || vr_strcmp(s, "sys") == 0)
        return false;
    if (g_cfg.enable_dev && vr_is_virtual_dev_leaf(s))
        return false;
    for (uint16_t i = 0; i < g_cfg.nbinds; i++) {
        const char *slash = vr_strrchr(g_cfg.binds[i].guest, '/');
        const char *bname = slash ? slash + 1 : g_cfg.binds[i].guest;
        if (vr_strcmp(s, bname) == 0)
            return false;
    }
    return true;
}

static long handle_openat(int dfd, const char *gpath, int flags, mode_t mode) {
    if (!gpath)
        return -EFAULT;

    bool excl_creat = ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL));
    bool nofollow   = (flags & O_NOFOLLOW) != 0;
    enum vr_resolve_mode rmode = (excl_creat || nofollow)
        ? VR_RES_NOFOLLOW
        : ((flags & O_CREAT) ? VR_RES_FOLLOW_CREAT : VR_RES_FOLLOW);

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;

    char *host_path   = ar->buf[0];
    char *guest_canon = ar->buf[1];
    char *lt          = ar->buf[2];

    int rc = vr_translate_path(dfd, gpath, rmode, host_path, guest_canon);
    if (rc < 0) {
        vr_arena_release(ar);
        return rc;
    }

    /* If O_NOFOLLOW (without O_CREAT|O_EXCL) hit an .l2s hardlink, resolve to
     * its regular backing file so safe_open(O_RDONLY|O_NOFOLLOW) succeeds! */
    if (nofollow && !excl_creat && g_cfg.enable_l2s) {
        ssize_t rl = sys_readlinkat(AT_FDCWD, host_path, lt, VR_PATH_MAX - 1);
        if (rl > 0) {
            lt[rl] = '\0';
            if (vr_is_l2s_target(lt)) {
                if (vr_translate_path(dfd, gpath, VR_RES_FOLLOW, host_path, guest_canon) < 0) {
                    vr_arena_release(ar);
                    return -ENOENT;
                }
            }
        }
    }

    int proc_fd = -1;
    if (vr_strncmp(guest_canon, "/proc/", 6) == 0 &&
        vr_proc_open_intercept(guest_canon, flags, &proc_fd)) {
        vr_arena_release(ar);
        return proc_fd;
    }

    if (!(flags & O_PATH) && vr_guest_is_readonly(guest_canon)) {
        bool want_write = ((flags & O_ACCMODE) != O_RDONLY) ||
                          ((flags & O_TRUNC) != 0) ||
                          ((flags & O_TMPFILE) == O_TMPFILE);
        if (!want_write && (flags & O_CREAT)) {
            struct vr_stat est;
            if (sys_newfstatat(AT_FDCWD, host_path, &est, AT_SYMLINK_NOFOLLOW) < 0)
                want_write = true;
        }
        if (want_write) {
            vr_arena_release(ar);
            return -EROFS;
        }
    }

    /* Release arena BEFORE blocking openat (e.g. FIFO open interrupted by siglongjmp)
     * whenever host_path fits in a compact 128-byte stack buffer. */
    struct open_ctx octx = { flags, mode };
    size_t hlen = vr_strlen(host_path);
    if (hlen < 128) {
        char short_host[128];
        memcpy(short_host, host_path, hlen + 1);
        vr_arena_release(ar);
        return vr_retry_with_dac_override(short_host, false, cb_openat, &octx);
    }

    long r = vr_retry_with_dac_override(host_path, false, cb_openat, &octx);
    vr_arena_release(ar);
    return r;
}

static long handle_openat2(int dfd, const char *gpath, const struct vr_open_how *how, size_t sz) {
    if (!how || sz < sizeof(struct vr_open_how) || sz > 4096)
        return -EINVAL;
    if (sz > sizeof(struct vr_open_how)) {
        const uint8_t *tail = (const uint8_t *)how + sizeof(struct vr_open_how);
        for (size_t i = 0; i < sz - sizeof(struct vr_open_how); i++) {
            if (tail[i] != 0)
                return -E2BIG;
        }
    }
    if (how->resolve & ~(uint64_t)(RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS |
                                   RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH |
                                   RESOLVE_IN_ROOT | RESOLVE_CACHED))
        return -EINVAL;
    bool needs_mode = ((how->flags & O_CREAT) != 0) ||
                      ((how->flags & O_TMPFILE) == O_TMPFILE);
    if ((!needs_mode && how->mode != 0) || (needs_mode && (how->mode & ~07777ULL) != 0))
        return -EINVAL;
    /* Never silently drop RESOLVE_* confinement flags; return -ENOSYS so callers
     * fall back explicitly instead of assuming confinement took effect. */
    if (how->resolve != 0)
        return -ENOSYS;
    return handle_openat(dfd, gpath, (int)how->flags, (mode_t)how->mode);
}

static long handle_newfstatat(int dfd, const char *gpath, struct vr_stat *st, int flags) {
    if (!gpath || !st)
        return -EFAULT;
    if ((flags & AT_EMPTY_PATH) && gpath[0] == '\0') {
        long r = VR_SYS4(__NR_newfstatat, dfd, "", st, flags);
        if (r == 0)
            spoof_stat_ids(st);
        return r;
    }

    /* Single-syscall fast path for dirfd + plain leaf under AT_SYMLINK_NOFOLLOW
     * (hot path of rg, fd, git status, find, ls, du, tar, rm -rf) */
    if (dfd >= 0 && (flags & AT_SYMLINK_NOFOLLOW) && is_plain_leaf_name(gpath)) {
        long r = VR_SYS4(__NR_newfstatat, dfd, gpath, st, AT_SYMLINK_NOFOLLOW);
        if (r == 0 && !S_ISLNK(st->st_mode)) {
            spoof_stat_ids(st);
            return 0;
        }
        if (r == -ENOENT)
            return -ENOENT;
    }

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;
    char *host_path   = ar->buf[0];
    char *guest_canon = ar->buf[1];

    enum vr_resolve_mode rmode = (flags & AT_SYMLINK_NOFOLLOW) ? VR_RES_NOFOLLOW : VR_RES_FOLLOW;
    int rc = vr_translate_path(dfd, gpath, rmode, host_path, guest_canon);
    if (rc < 0) {
        vr_arena_release(ar);
        return rc;
    }

    long r = sys_newfstatat(AT_FDCWD, host_path, st, AT_SYMLINK_NOFOLLOW);
    if (r < 0) {
        if ((r == -EACCES || r == -ENOENT) && vr_proc_stat_intercept(guest_canon, st))
            r = 0;
        vr_arena_release(ar);
        return r;
    }

    vr_l2s_stat_fixup(host_path, st);
    spoof_stat_ids(st);
    vr_arena_release(ar);
    return 0;
}

static long handle_statx(int dfd, const char *gpath, int flags, unsigned int mask, struct vr_statx *stx) {
    if (!gpath || !stx)
        return -EFAULT;
    if ((flags & AT_EMPTY_PATH) && gpath[0] == '\0') {
        long r = VR_SYS5(__NR_statx, dfd, "", flags, mask, stx);
        if (r == 0)
            spoof_statx_ids(stx);
        return r;
    }

    if (dfd >= 0 && (flags & AT_SYMLINK_NOFOLLOW) && is_plain_leaf_name(gpath)) {
        long r = VR_SYS5(__NR_statx, dfd, gpath, flags, mask, stx);
        if (r == 0 && !S_ISLNK(stx->stx_mode)) {
            spoof_statx_ids(stx);
            return 0;
        }
        if (r == -ENOENT)
            return -ENOENT;
    }

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;
    char *host_path   = ar->buf[0];
    char *guest_canon = ar->buf[1];

    enum vr_resolve_mode rmode = (flags & AT_SYMLINK_NOFOLLOW) ? VR_RES_NOFOLLOW : VR_RES_FOLLOW;
    int rc = vr_translate_path(dfd, gpath, rmode, host_path, guest_canon);
    if (rc < 0) {
        vr_arena_release(ar);
        return rc;
    }

    long r = VR_SYS5(__NR_statx, AT_FDCWD, host_path, flags | AT_SYMLINK_NOFOLLOW, mask, stx);
    if (r < 0) {
        struct vr_stat st;
        if ((r == -EACCES || r == -ENOENT) && vr_proc_stat_intercept(guest_canon, &st)) {
            memset(stx, 0, sizeof(*stx));
            stx->stx_mask    = STATX_TYPE | STATX_MODE | STATX_NLINK | STATX_UID | STATX_GID | STATX_INO;
            stx->stx_mode    = (uint16_t)st.st_mode;
            stx->stx_nlink   = st.st_nlink;
            stx->stx_ino     = st.st_ino;
            stx->stx_blksize = 4096;
            r = 0;
        }
        vr_arena_release(ar);
        return r;
    }

    vr_l2s_statx_fixup(host_path, mask, stx);
    spoof_statx_ids(stx);
    vr_arena_release(ar);
    return 0;
}

static long handle_readlinkat(int dfd, const char *gpath, char *buf, size_t bufsz) {
    if (!gpath || !buf)
        return -EFAULT;
    if (bufsz == 0)
        return -EINVAL;

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;
    char *host_path   = ar->buf[0];
    char *guest_canon = ar->buf[1];
    char *raw_target  = ar->buf[2];
    char *detrans     = ar->buf[3];

    int rc = vr_translate_path(dfd, gpath, VR_RES_NOFOLLOW, host_path, guest_canon);
    if (rc < 0) {
        vr_arena_release(ar);
        return rc;
    }

    int pr = vr_proc_readlink(guest_canon, buf, bufsz);
    if (pr > 0) {
        vr_arena_release(ar);
        return pr;
    }

    ssize_t rl = sys_readlinkat(AT_FDCWD, host_path, raw_target, VR_PATH_MAX - 1);
    if (rl < 0) {
        vr_arena_release(ar);
        return rl;
    }
    raw_target[rl] = '\0';

    /* Emulated .l2s hardlinks are regular files to the guest, NOT symlinks! */
    if (g_cfg.enable_l2s && vr_is_l2s_target(raw_target)) {
        vr_arena_release(ar);
        return -EINVAL;
    }

    /* Detranslate host rootfs prefix on /proc/<pid>/fd/<N> magic symlinks */
    if (vr_strncmp(guest_canon, "/proc/", 6) == 0) {
        vr_detranslate_path(raw_target, detrans);
        size_t dlen = vr_strlen(detrans);
        if (dlen > bufsz)
            dlen = bufsz;
        memcpy(buf, detrans, dlen);
        vr_arena_release(ar);
        return (long)dlen;
    }

    size_t copy = (size_t)rl > bufsz ? bufsz : (size_t)rl;
    memcpy(buf, raw_target, copy);
    vr_arena_release(ar);
    return (long)copy;
}

struct long_unix_slot {
    int  fd;
    char guest_path[108];
};
static struct long_unix_slot g_long_unix[16];
static vr_spinlock_t         g_long_unix_lock;

static void record_long_unix_fd(int fd, const char *guest_canon) {
    vr_sigset_t saved_mask = vr_spin_lock_irqsave(&g_long_unix_lock);
    int slot = -1;
    int stale_slot = -1;
    struct vr_stat st;
    for (int i = 0; i < 16; i++) {
        if (g_long_unix[i].fd == fd) {
            slot = i;
            break;
        }
        if (g_long_unix[i].fd <= 0) {
            if (stale_slot < 0)
                stale_slot = i;
        } else if (sys_fstat(g_long_unix[i].fd, &st) < 0 || !S_ISSOCK(st.st_mode)) {
            g_long_unix[i].fd = 0;
            g_long_unix[i].guest_path[0] = '\0';
            if (stale_slot < 0)
                stale_slot = i;
        }
    }
    if (slot < 0)
        slot = (stale_slot >= 0) ? stale_slot : 0;
    g_long_unix[slot].fd = fd;
    vr_strlcpy(g_long_unix[slot].guest_path, guest_canon, sizeof(g_long_unix[slot].guest_path));
    vr_spin_unlock_irqrestore(&g_long_unix_lock, saved_mask);
}

/* Prepare a translated filesystem AF_UNIX sockaddr (with /proc/self/fd/<dirfd>/<leaf>
 * fallback when host_path >= 108 bytes).
 * Returns:
 *   0 : non-filesystem or non-AF_UNIX address (caller passes raw addr through)
 *   1 : translated into *un_out / *out_len (*out_dfd >= 0 if temporary O_PATH dirfd opened)
 *  <0 : negative errno
 */
static int prepare_unix_sockaddr(const void *addr, socklen_t addrlen, bool is_bind,
                                 struct vr_sockaddr_un *un_out, socklen_t *out_len,
                                 int *out_dfd, char saved_gcanon[108]) {
    *out_dfd = -1;
    if (!addr || addrlen <= offsetof(struct vr_sockaddr_un, sun_path) ||
        *(const uint16_t *)addr != AF_UNIX)
        return 0;

    const struct vr_sockaddr_un *un_in = (const struct vr_sockaddr_un *)addr;
    size_t max_path = addrlen - offsetof(struct vr_sockaddr_un, sun_path);
    if (max_path == 0 || un_in->sun_path[0] == '\0')
        return 0;

    char gpath[128];
    size_t glen = vr_strnlen(un_in->sun_path, max_path < 108 ? max_path : 108);
    memcpy(gpath, un_in->sun_path, glen);
    gpath[glen] = '\0';

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;
    char *host_path   = ar->buf[0];
    char *parent      = ar->buf[1];
    char *guest_canon = ar->buf[2];

    enum vr_resolve_mode rmode = is_bind ? VR_RES_CREATE : VR_RES_FOLLOW;
    int rc = vr_translate_path(AT_FDCWD, gpath, rmode, host_path, guest_canon);
    if (rc < 0) {
        vr_arena_release(ar);
        return rc;
    }
    if (is_bind && vr_guest_is_readonly(guest_canon)) {
        vr_arena_release(ar);
        return -EROFS;
    }
    if (saved_gcanon)
        vr_strlcpy(saved_gcanon, guest_canon, 108);

    memset(un_out, 0, sizeof(*un_out));
    un_out->sun_family = AF_UNIX;

    size_t hlen = vr_strlen(host_path);
    if (hlen < sizeof(un_out->sun_path)) {
        memcpy(un_out->sun_path, host_path, hlen + 1);
        *out_len = (socklen_t)(offsetof(struct vr_sockaddr_un, sun_path) + hlen + 1);
    } else {
        /* Host path exceeds 107-byte sun_path limit (common under /data/user/0/...):
         * open parent directory with O_PATH and address via /proc/self/fd/<dfd>/<leaf>. */
        vr_strlcpy(parent, host_path, VR_PATH_MAX);
        char *slash = vr_strrchr(parent, '/');
        if (!slash || slash == parent) {
            vr_arena_release(ar);
            return -ENAMETOOLONG;
        }
        *slash = '\0';
        const char *leaf = slash + 1;

        long dfd = sys_openat(AT_FDCWD, parent, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
        if (dfd < 0) {
            vr_arena_release(ar);
            return (int)dfd;
        }
        int flen = vr_snprintf(un_out->sun_path, sizeof(un_out->sun_path),
                               "/proc/self/fd/%d/%s", (int)dfd, leaf);
        if (flen < 0 || (size_t)flen >= sizeof(un_out->sun_path)) {
            sys_close((int)dfd);
            vr_arena_release(ar);
            return -ENAMETOOLONG;
        }
        *out_dfd = (int)dfd;
        *out_len = (socklen_t)(offsetof(struct vr_sockaddr_un, sun_path) + (size_t)flen + 1);
    }

    /* Release arena BEFORE potentially blocking connect/sendto/sendmsg syscall */
    vr_arena_release(ar);
    return 1;
}

/* Unified AF_UNIX sun_path translator for bind, connect, and sendto. */
static long handle_unix_sockaddr_call(long nr, int sockfd, const void *addr, socklen_t addrlen,
                                      long s_buf, long s_len, long s_flags) {
    if (nr == __NR_bind && vr_netlink_is_fake(sockfd))
        return vr_netlink_bind(sockfd, addr, addrlen);

    struct vr_sockaddr_un un_out;
    socklen_t new_len = 0;
    int dfd = -1;
    char saved_gcanon[108];
    saved_gcanon[0] = '\0';

    int pr = prepare_unix_sockaddr(addr, addrlen, nr == __NR_bind,
                                   &un_out, &new_len, &dfd,
                                   nr == __NR_bind ? saved_gcanon : NULL);
    if (pr < 0)
        return pr;
    if (pr == 0) {
        if (nr == __NR_sendto)
            return VR_SYS6(__NR_sendto, sockfd, s_buf, s_len, s_flags, addr, addrlen);
        return VR_SYS3(nr, sockfd, addr, addrlen);
    }

    long ret = (nr == __NR_sendto)
        ? VR_SYS6(__NR_sendto, sockfd, s_buf, s_len, s_flags, &un_out, new_len)
        : VR_SYS3(nr, sockfd, &un_out, new_len);
    if (dfd >= 0) {
        sys_close(dfd);
        if (ret == 0 && nr == __NR_bind)
            record_long_unix_fd(sockfd, saved_gcanon);
    }
    return ret;
}

static void write_unix_sockaddr_bounded(void *dst_addr,
                                        socklen_t *dst_len_ptr,
                                        socklen_t orig_cap,
                                        const char *guest_path) {
    struct vr_sockaddr_un out_un;
    const socklen_t sun_off = (socklen_t)offsetof(struct vr_sockaddr_un, sun_path);
    size_t glen = vr_strlen(guest_path);
    if (glen >= sizeof(out_un.sun_path))
        glen = sizeof(out_un.sun_path) - 1;
    socklen_t full_len = (socklen_t)(sun_off + glen + 1);
    memset(&out_un, 0, sizeof(out_un));
    out_un.sun_family = AF_UNIX;
    memcpy(out_un.sun_path, guest_path, glen + 1);
    socklen_t copy_n = (full_len < orig_cap) ? full_len : orig_cap;
    if (copy_n > 0)
        memcpy(dst_addr, &out_un, copy_n);
    *dst_len_ptr = full_len;
}

static void detranslate_sockaddr_to_caller(int sockfd,
                                           const void *src_addr,
                                           socklen_t src_len,
                                           void *dst_addr,
                                           socklen_t *dst_len_ptr,
                                           socklen_t orig_cap) {
    const socklen_t sun_off = (socklen_t)offsetof(struct vr_sockaddr_un, sun_path);
    if (!src_addr || !dst_addr || !dst_len_ptr)
        return;

    if (src_len > sun_off) {
        const struct vr_sockaddr_un *un = (const struct vr_sockaddr_un *)src_addr;
        if (un->sun_family == AF_UNIX && un->sun_path[0] == '/') {
            size_t max_p = (size_t)(src_len - sun_off);
            char hpath[128];
            size_t n = vr_strnlen(un->sun_path, max_p < 108 ? max_p : 108);
            memcpy(hpath, un->sun_path, n);
            hpath[n] = '\0';

            if (vr_strncmp(hpath, "/proc/self/fd/", 14) == 0) {
                char saved_gpath[108];
                bool matched = false;
                vr_sigset_t saved_mask = vr_spin_lock_irqsave(&g_long_unix_lock);
                for (int i = 0; i < 16; i++) {
                    if (g_long_unix[i].fd > 0) {
                        const char *hleaf = vr_strrchr(hpath, '/');
                        const char *gleaf = vr_strrchr(g_long_unix[i].guest_path, '/');
                        if (g_long_unix[i].fd == sockfd ||
                            (hleaf && gleaf && vr_strcmp(hleaf, gleaf) == 0)) {
                            vr_strlcpy(saved_gpath, g_long_unix[i].guest_path, sizeof(saved_gpath));
                            matched = true;
                            break;
                        }
                    }
                }
                vr_spin_unlock_irqrestore(&g_long_unix_lock, saved_mask);
                if (matched) {
                    write_unix_sockaddr_bounded(dst_addr, dst_len_ptr, orig_cap, saved_gpath);
                    return;
                }
            }

            struct vr_arena *ar = vr_arena_acquire();
            if (ar) {
                char *gpath = ar->buf[0];
                vr_detranslate_path(hpath, gpath);
                size_t glen = vr_strlen(gpath);
                if (glen < sizeof(un->sun_path)) {
                    write_unix_sockaddr_bounded(dst_addr, dst_len_ptr, orig_cap, gpath);
                    vr_arena_release(ar);
                    return;
                }
                vr_arena_release(ar);
            }
        }
    }

    if (src_addr != dst_addr) {
        socklen_t copy_n = (src_len < orig_cap) ? src_len : orig_cap;
        if (copy_n > 0)
            memcpy(dst_addr, src_addr, copy_n);
        *dst_len_ptr = src_len;
    }
}

static long handle_sockaddr_out_3or4(int nr, long a0, void *addr,
                                     socklen_t *addrlen_ptr, long flags, bool has_flags) {
    if (!addr || !addrlen_ptr) {
        return has_flags ? VR_SYS4(nr, a0, addr, addrlen_ptr, flags)
                         : VR_SYS3(nr, a0, addr, addrlen_ptr);
    }
    socklen_t orig_cap = *addrlen_ptr;
    if (orig_cap < sizeof(struct vr_sockaddr_un)) {
        uint8_t kbuf[128];
        socklen_t klen = sizeof(kbuf);
        long r = has_flags ? VR_SYS4(nr, a0, kbuf, &klen, flags)
                           : VR_SYS3(nr, a0, kbuf, &klen);
        if (r >= 0)
            detranslate_sockaddr_to_caller((int)a0, kbuf, klen, addr, addrlen_ptr, orig_cap);
        return r;
    }
    long r = has_flags ? VR_SYS4(nr, a0, addr, addrlen_ptr, flags)
                       : VR_SYS3(nr, a0, addr, addrlen_ptr);
    if (r >= 0)
        detranslate_sockaddr_to_caller((int)a0, addr, *addrlen_ptr, addr, addrlen_ptr, orig_cap);
    return r;
}

static long handle_recvfrom_sockaddr(long a0, long a1, long a2, long a3,
                                     void *addr, socklen_t *addrlen_ptr) {
    if (!addr || !addrlen_ptr)
        return VR_SYS6(__NR_recvfrom, a0, a1, a2, a3, addr, addrlen_ptr);
    socklen_t orig_cap = *addrlen_ptr;
    if (vr_netlink_is_fake((int)a0)) {
        long r = VR_SYS6(__NR_recvfrom, a0, a1, a2, a3, addr, addrlen_ptr);
        if (r >= 0) {
            vr_netlink_fix_recvfrom((int)a0, addr, &orig_cap);
            *addrlen_ptr = orig_cap;
        }
        return r;
    }
    if (orig_cap < sizeof(struct vr_sockaddr_un)) {
        uint8_t kbuf[128];
        socklen_t klen = sizeof(kbuf);
        long r = VR_SYS6(__NR_recvfrom, a0, a1, a2, a3, kbuf, &klen);
        if (r >= 0)
            detranslate_sockaddr_to_caller((int)a0, kbuf, klen, addr, addrlen_ptr, orig_cap);
        return r;
    }
    long r = VR_SYS6(__NR_recvfrom, a0, a1, a2, a3, addr, addrlen_ptr);
    if (r >= 0)
        detranslate_sockaddr_to_caller((int)a0, addr, *addrlen_ptr, addr, addrlen_ptr, orig_cap);
    return r;
}

static long handle_recvmsg_sockaddr(long a0, struct vr_msghdr *m, long a2) {
    if (!m || !m->msg_name)
        return VR_SYS3(__NR_recvmsg, a0, m, a2);
    socklen_t orig_namelen = m->msg_namelen;
    if (vr_netlink_is_fake((int)a0)) {
        long r = VR_SYS3(__NR_recvmsg, a0, m, a2);
        if (r >= 0 && orig_namelen > 0) {
            vr_netlink_fix_recvfrom((int)a0, m->msg_name, &orig_namelen);
            m->msg_namelen = orig_namelen;
        }
        return r;
    }
    if (orig_namelen < sizeof(struct vr_sockaddr_un)) {
        struct vr_msghdr mcopy = *m;
        uint8_t kbuf[128];
        mcopy.msg_name    = kbuf;
        mcopy.msg_namelen = sizeof(kbuf);
        long r = VR_SYS3(__NR_recvmsg, a0, &mcopy, a2);
        if (r >= 0) {
            m->msg_controllen = mcopy.msg_controllen;
            m->msg_flags      = mcopy.msg_flags;
            if (mcopy.msg_namelen > 0) {
                detranslate_sockaddr_to_caller((int)a0, kbuf, mcopy.msg_namelen,
                                               m->msg_name, &m->msg_namelen, orig_namelen);
            } else {
                m->msg_namelen = 0;
            }
        }
        return r;
    }
    long r = VR_SYS3(__NR_recvmsg, a0, m, a2);
    if (r >= 0 && m->msg_namelen > 0) {
        detranslate_sockaddr_to_caller((int)a0, m->msg_name, m->msg_namelen,
                                       m->msg_name, &m->msg_namelen, orig_namelen);
    }
    return r;
}

static long dispatch_cred_syscall(int nr, long a0, long a1, long a2) {
    struct vr_cred cr = vr_get_current_cred();

    switch (nr) {
    case __NR_getuid:  return cr.ruid;
    case __NR_geteuid: return cr.euid;
    case __NR_getgid:  return cr.rgid;
    case __NR_getegid: return cr.egid;

    case __NR_getresuid:
        if (!a0 || !a1 || !a2) return -EFAULT;
        *(uid_t *)a0 = cr.ruid;
        *(uid_t *)a1 = cr.euid;
        *(uid_t *)a2 = cr.suid;
        return 0;

    case __NR_getresgid:
        if (!a0 || !a1 || !a2) return -EFAULT;
        *(gid_t *)a0 = cr.rgid;
        *(gid_t *)a1 = cr.egid;
        *(gid_t *)a2 = cr.sgid;
        return 0;

    case __NR_getgroups: {
        int size = (int)a0;
        gid_t *list = (gid_t *)a1;
        if (size < 0) return -EINVAL;
        if (size == 0) return 1;
        if (!list) return -EFAULT;
        list[0] = cr.egid;
        return 1;
    }

    case __NR_setgroups:
        return (cr.euid == 0 || cr.caps_effective) ? 0 : -EPERM;

    case __NR_setuid: {
        uid_t u = (uid_t)a0;
        bool priv = (cr.euid == 0 || cr.caps_effective);
        if (!priv && u != cr.ruid && u != cr.suid)
            return -EPERM;
        if (priv) { cr.ruid = u; cr.suid = u; }
        cr.euid = u; cr.fsuid = u;
        if (cr.ruid != 0 && cr.euid != 0 && cr.suid != 0 && !cr.keep_caps)
            cr.caps_effective = 0;
        set_current_cred(&cr);
        return 0;
    }

    case __NR_setgid: {
        gid_t g = (gid_t)a0;
        bool priv = (cr.euid == 0 || cr.caps_effective);
        if (!priv && g != cr.rgid && g != cr.sgid)
            return -EPERM;
        if (priv) { cr.rgid = g; cr.sgid = g; }
        cr.egid = g; cr.fsgid = g;
        set_current_cred(&cr);
        return 0;
    }

    case __NR_setreuid: {
        uid_t ru = (uid_t)a0, eu = (uid_t)a1;
        bool priv = (cr.euid == 0 || cr.caps_effective);
        if (!priv) {
            if (ru != (uid_t)-1 && ru != cr.ruid && ru != cr.euid) return -EPERM;
            if (eu != (uid_t)-1 && eu != cr.ruid && eu != cr.euid && eu != cr.suid) return -EPERM;
        }
        if (eu != (uid_t)-1) {
            if (ru != (uid_t)-1 || eu != cr.ruid) cr.suid = eu;
            cr.euid = eu; cr.fsuid = eu;
        }
        if (ru != (uid_t)-1) cr.ruid = ru;
        if (cr.ruid != 0 && cr.euid != 0 && cr.suid != 0 && !cr.keep_caps)
            cr.caps_effective = 0;
        set_current_cred(&cr);
        return 0;
    }

    case __NR_setregid: {
        gid_t rg = (gid_t)a0, eg = (gid_t)a1;
        bool priv = (cr.euid == 0 || cr.caps_effective);
        if (!priv) {
            if (rg != (gid_t)-1 && rg != cr.rgid && rg != cr.egid) return -EPERM;
            if (eg != (gid_t)-1 && eg != cr.rgid && eg != cr.egid && eg != cr.sgid) return -EPERM;
        }
        if (eg != (gid_t)-1) {
            if (rg != (gid_t)-1 || eg != cr.rgid) cr.sgid = eg;
            cr.egid = eg; cr.fsgid = eg;
        }
        if (rg != (gid_t)-1) cr.rgid = rg;
        set_current_cred(&cr);
        return 0;
    }

    case __NR_setresuid: {
        uid_t ru = (uid_t)a0, eu = (uid_t)a1, su = (uid_t)a2;
        bool priv = (cr.euid == 0 || cr.caps_effective);
        if (!priv) {
            if (ru != (uid_t)-1 && ru != cr.ruid && ru != cr.euid && ru != cr.suid) return -EPERM;
            if (eu != (uid_t)-1 && eu != cr.ruid && eu != cr.euid && eu != cr.suid) return -EPERM;
            if (su != (uid_t)-1 && su != cr.ruid && su != cr.euid && su != cr.suid) return -EPERM;
        }
        if (ru != (uid_t)-1) cr.ruid = ru;
        if (eu != (uid_t)-1) { cr.euid = eu; cr.fsuid = eu; }
        if (su != (uid_t)-1) cr.suid = su;
        if (cr.ruid != 0 && cr.euid != 0 && cr.suid != 0 && !cr.keep_caps)
            cr.caps_effective = 0;
        set_current_cred(&cr);
        return 0;
    }

    case __NR_setresgid: {
        gid_t rg = (gid_t)a0, eg = (gid_t)a1, sg = (gid_t)a2;
        bool priv = (cr.euid == 0 || cr.caps_effective);
        if (!priv) {
            if (rg != (gid_t)-1 && rg != cr.rgid && rg != cr.egid && rg != cr.sgid) return -EPERM;
            if (eg != (gid_t)-1 && eg != cr.rgid && eg != cr.egid && eg != cr.sgid) return -EPERM;
            if (sg != (gid_t)-1 && sg != cr.rgid && sg != cr.egid && sg != cr.sgid) return -EPERM;
        }
        if (rg != (gid_t)-1) cr.rgid = rg;
        if (eg != (gid_t)-1) { cr.egid = eg; cr.fsgid = eg; }
        if (sg != (gid_t)-1) cr.sgid = sg;
        set_current_cred(&cr);
        return 0;
    }

    case __NR_setfsuid: {
        uid_t old = cr.fsuid;
        uid_t u = (uid_t)a0;
        if (cr.euid == 0 || cr.caps_effective || u == cr.ruid || u == cr.euid || u == cr.suid) {
            cr.fsuid = u;
            set_current_cred(&cr);
        }
        return old;
    }

    case __NR_setfsgid: {
        gid_t old = cr.fsgid;
        gid_t g = (gid_t)a0;
        if (cr.euid == 0 || cr.caps_effective || g == cr.rgid || g == cr.egid || g == cr.sgid) {
            cr.fsgid = g;
            set_current_cred(&cr);
        }
        return old;
    }

    case __NR_capget: {
        struct vr_cap_header *hdr = (struct vr_cap_header *)a0;
        struct vr_cap_data *data  = (struct vr_cap_data *)a1;
        if (!hdr) return -EFAULT;
        if (data) {
            uint32_t c = (cr.euid == 0 || cr.caps_effective) ? 0xffffffffU : 0U;
            data[0] = (struct vr_cap_data){ c, c, 0 };
            data[1] = (struct vr_cap_data){ 0x000001ffU, 0x000001ffU, 0 };
        }
        return 0;
    }

    case __NR_capset:
        return 0;

    case __NR_fchown: {
        struct vr_stat st;
        long sr = sys_fstat((int)a0, &st);
        if (sr < 0) return sr;
        long r = VR_SYS3(__NR_fchown, a0, a1, a2);
        if ((r == -EPERM || r == -EACCES) && (cr.euid == 0 || cr.caps_effective))
            return 0;
        return r;
    }

    case __NR_fchmod: {
        long r = VR_SYS2(__NR_fchmod, a0, a1);
        if ((r == -EPERM || r == -EACCES) && (cr.euid == 0 || cr.caps_effective))
            r = VR_SYS2(__NR_fchmod, a0, (mode_t)a1 & ~(S_ISUID | S_ISGID));
        return r;
    }

    default:
        return -ENOSYS;
    }
}

static long dispatch_path_misc(int nr, long a0, long a1, long a2, long a3, long a4) {
    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;

    char *host1  = ar->buf[0];
    char *host2   = ar->buf[1];
    char *gcanon  = ar->buf[2];
    char *aux     = ar->buf[3];
    char *gcanon2 = ar->buf[4];
    long ret = -ENOSYS;
    int rc;

    #define OUT(v) do { ret = (v); goto out; } while (0)

    switch (nr) {
    case __NR_faccessat:
    case __NR_faccessat2: {
        if (!a1) OUT(-EFAULT);
        int flags = (nr == __NR_faccessat2) ? (int)a3 : 0;
        if ((flags & AT_EMPTY_PATH) && ((const char *)a1)[0] == '\0')
            OUT(VR_SYS4(__NR_faccessat2, a0, "", a2, flags));
        enum vr_resolve_mode rmode = (flags & AT_SYMLINK_NOFOLLOW) ? VR_RES_NOFOLLOW : VR_RES_FOLLOW;
        rc = vr_translate_path((int)a0, (const char *)a1, rmode, host1, gcanon);
        if (rc < 0) OUT(rc);
        long r = (nr == __NR_faccessat2)
            ? VR_SYS4(__NR_faccessat2, AT_FDCWD, host1, a2, flags & ~AT_EACCESS)
            : VR_SYS3(__NR_faccessat, AT_FDCWD, host1, a2);
        if (r == 0 && (a2 & W_OK) && vr_guest_is_readonly(gcanon))
            OUT(-EROFS);
        if (r < 0) {
            struct vr_stat pst;
            if ((r == -EACCES || r == -ENOENT) && vr_proc_stat_intercept(gcanon, &pst))
                OUT(((a2 & W_OK) == 0) ? 0 : -EACCES);
        }
        OUT(r);
    }

    case __NR_getcwd: {
        if (!a0) OUT(-EFAULT);
        if ((size_t)a1 == 0) OUT(-EINVAL);
        long r = VR_SYS2(__NR_getcwd, host1, VR_PATH_MAX);
        if (r < 0) OUT(r);
        vr_detranslate_path(host1, gcanon);
        size_t glen = vr_strlen(gcanon) + 1;
        if ((size_t)a1 < glen) OUT(-ERANGE);
        memcpy((void *)a0, gcanon, glen);
        OUT((long)glen);
    }

    case __NR_chdir:
        rc = vr_translate_path(AT_FDCWD, (const char *)a0, VR_RES_FOLLOW, host1, NULL);
        if (rc < 0) OUT(rc);
        OUT(VR_SYS1(__NR_chdir, host1));

    case __NR_chroot: {
        rc = vr_translate_path(AT_FDCWD, (const char *)a0, VR_RES_FOLLOW, host1, gcanon);
        if (rc < 0) OUT(rc);
        struct vr_cred cr = vr_get_current_cred();
        if (g_cfg.id_mode == VR_ID_NONE || (cr.euid != 0 && !cr.caps_effective))
            OUT(-EPERM);
        OUT(vr_strcmp(gcanon, "/") == 0 ? 0 : -EPERM);
    }

    case __NR_mkdirat:
        rc = vr_translate_path((int)a0, (const char *)a1, VR_RES_CREATE, host1, gcanon);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon)) OUT(-EROFS);
        OUT(VR_SYS3(__NR_mkdirat, AT_FDCWD, host1, a2));

    case __NR_mknodat: {
        rc = vr_translate_path((int)a0, (const char *)a1, VR_RES_CREATE, host1, gcanon);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon)) OUT(-EROFS);
        long r = VR_SYS4(__NR_mknodat, AT_FDCWD, host1, a2, a3);
        if ((r == -EPERM || r == -EACCES) && g_cfg.id_mode != VR_ID_NONE &&
            (S_ISCHR((mode_t)a2) || S_ISBLK((mode_t)a2))) {
            struct vr_cred cr = vr_get_current_cred();
            if (cr.euid == 0 || cr.caps_effective) {
                long fd = VR_SYS4(__NR_openat, AT_FDCWD, host1,
                                  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                                  (mode_t)a2 & 0777);
                if (fd >= 0) {
                    sys_close((int)fd);
                    OUT(0);
                }
            }
        }
        OUT(r);
    }

    case __NR_unlinkat: {
        rc = vr_translate_path((int)a0, (const char *)a1, VR_RES_NOFOLLOW, host1, gcanon);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon)) OUT(-EROFS);
        bool is_dir = ((int)a2 & AT_REMOVEDIR) != 0;
        aux[0] = '\0';
        if (!is_dir)
            vr_l2s_pre_unlink(host1, aux);

        struct unlink_ctx uctx = { (int)a2 };
        long r = vr_retry_with_dac_override(host1, is_dir, cb_unlinkat, &uctx);
        if (r == 0) {
            if (is_dir)
                vr_dircache_invalidate_all();
            else if (aux[0])
                vr_l2s_post_unlink(aux);
        }
        OUT(r);
    }

    case __NR_symlinkat:
        if (!a0 || !a2) OUT(-EFAULT);
        rc = vr_translate_path((int)a1, (const char *)a2, VR_RES_CREATE, host2, gcanon2);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon2)) OUT(-EROFS);
        vr_dircache_invalidate_all();
        OUT(VR_SYS3(__NR_symlinkat, a0, AT_FDCWD, host2));

    case __NR_linkat: {
        enum vr_resolve_mode omode = ((int)a4 & AT_SYMLINK_FOLLOW) ? VR_RES_FOLLOW : VR_RES_NOFOLLOW;
        rc = vr_translate_path((int)a0, (const char *)a1, omode, host1, gcanon);
        if (rc < 0) OUT(rc);
        rc = vr_translate_path((int)a2, (const char *)a3, VR_RES_CREATE, host2, gcanon2);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon) || vr_guest_is_readonly(gcanon2)) OUT(-EROFS);

        if (g_cfg.enable_l2s) {
            ssize_t rl = sys_readlinkat(AT_FDCWD, host1, aux, VR_PATH_MAX - 1);
            if (rl > 0) {
                aux[rl] = '\0';
                if (vr_is_l2s_target(aux))
                    OUT(vr_l2s_linkat(host1, host2));
            }
        }
        if (g_cfg.enable_l2s && g_cfg.force_l2s)
            OUT(vr_l2s_linkat(host1, host2));
        long r = VR_SYS5(__NR_linkat, AT_FDCWD, host1, AT_FDCWD, host2, a4);
        if ((r == -EACCES || r == -EPERM || r == -EXDEV) && g_cfg.enable_l2s)
            OUT(vr_l2s_linkat(host1, host2));
        OUT(r);
    }

    case __NR_renameat:
    case __NR_renameat2: {
        unsigned int rflags = (nr == __NR_renameat2) ? (unsigned int)a4 : 0;
        rc = vr_translate_path((int)a0, (const char *)a1, VR_RES_NOFOLLOW, host1, gcanon);
        if (rc < 0) OUT(rc);
        rc = vr_translate_path((int)a2, (const char *)a3, VR_RES_NOFOLLOW, host2, gcanon2);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon) || vr_guest_is_readonly(gcanon2)) OUT(-EROFS);

        aux[0] = '\0';
        if (g_cfg.enable_l2s && !(rflags & (RENAME_NOREPLACE | RENAME_EXCHANGE))) {
            char *src_interm = ar->buf[5];
            vr_l2s_pre_unlink(host1, src_interm);
            vr_l2s_pre_unlink(host2, aux);
            if (src_interm[0] != '\0' && vr_strcmp(src_interm, aux) == 0)
                OUT(0);
            if (vr_strcmp(host1, host2) == 0)
                aux[0] = '\0';
        }

        long r = (nr == __NR_renameat2)
            ? VR_SYS5(__NR_renameat2, AT_FDCWD, host1, AT_FDCWD, host2, rflags)
            : VR_SYS4(__NR_renameat, AT_FDCWD, host1, AT_FDCWD, host2);
        if (r == 0) {
            vr_dircache_invalidate_all();
            if (aux[0])
                vr_l2s_post_unlink(aux);
        }
        OUT(r);
    }

    case __NR_fchownat: {
        int flags = (int)a4;
        if ((flags & AT_EMPTY_PATH) && a1 && ((const char *)a1)[0] == '\0')
            OUT(dispatch_cred_syscall(__NR_fchown, a0, a2, a3));
        enum vr_resolve_mode rmode = (flags & AT_SYMLINK_NOFOLLOW) ? VR_RES_NOFOLLOW : VR_RES_FOLLOW;
        rc = vr_translate_path((int)a0, (const char *)a1, rmode, host1, gcanon);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon)) OUT(-EROFS);
        struct vr_stat st;
        long sr = sys_newfstatat(AT_FDCWD, host1, &st, AT_SYMLINK_NOFOLLOW);
        if (sr < 0) OUT(sr);
        long r = VR_SYS5(__NR_fchownat, AT_FDCWD, host1, a2, a3, AT_SYMLINK_NOFOLLOW);
        if ((r == -EPERM || r == -EACCES) && g_cfg.id_mode != VR_ID_NONE) {
            struct vr_cred cr = vr_get_current_cred();
            if (cr.euid == 0 || cr.caps_effective)
                OUT(0);
        }
        OUT(r);
    }

    case __NR_fchmodat:
    case __NR_fchmodat2: {
        int flags = (nr == __NR_fchmodat2) ? (int)a3 : 0;
        enum vr_resolve_mode rmode = (flags & AT_SYMLINK_NOFOLLOW) ? VR_RES_NOFOLLOW : VR_RES_FOLLOW;
        rc = vr_translate_path((int)a0, (const char *)a1, rmode, host1, gcanon);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon)) OUT(-EROFS);
        if (flags & AT_SYMLINK_NOFOLLOW) {
            ssize_t rl = sys_readlinkat(AT_FDCWD, host1, aux, VR_PATH_MAX - 1);
            if (rl >= 0) {
                aux[rl] = '\0';
                if (!vr_is_l2s_target(aux))
                    OUT(-EOPNOTSUPP);
                struct vr_stat st;
                if (vr_translate_path((int)a0, (const char *)a1, VR_RES_FOLLOW, host2, NULL) == 0 &&
                    sys_newfstatat(AT_FDCWD, host2, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                    vr_strlcpy(host1, host2, VR_PATH_MAX);
                } else {
                    OUT(0);
                }
            }
        }
        long r = VR_SYS4(__NR_fchmodat, AT_FDCWD, host1, a2, 0);
        if ((r == -EPERM || r == -EACCES) && g_cfg.id_mode != VR_ID_NONE)
            r = VR_SYS4(__NR_fchmodat, AT_FDCWD, host1, (mode_t)a2 & ~(S_ISUID | S_ISGID), 0);
        OUT(r);
    }

    case __NR_utimensat: {
        int flags = (int)a3;
        if (!a1 || ((flags & AT_EMPTY_PATH) && ((const char *)a1)[0] == '\0'))
            OUT(VR_SYS4(__NR_utimensat, a0, a1, a2, a3));
        enum vr_resolve_mode rmode = (flags & AT_SYMLINK_NOFOLLOW) ? VR_RES_NOFOLLOW : VR_RES_FOLLOW;
        rc = vr_translate_path((int)a0, (const char *)a1, rmode, host1, gcanon);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon)) OUT(-EROFS);
        if (flags & AT_SYMLINK_NOFOLLOW) {
            ssize_t rl = sys_readlinkat(AT_FDCWD, host1, aux, VR_PATH_MAX - 1);
            if (rl > 0) {
                aux[rl] = '\0';
                struct vr_stat st;
                if (vr_is_l2s_target(aux) &&
                    vr_translate_path((int)a0, (const char *)a1, VR_RES_FOLLOW, host2, NULL) == 0 &&
                    sys_newfstatat(AT_FDCWD, host2, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                    vr_strlcpy(host1, host2, VR_PATH_MAX);
                }
            }
        }
        OUT(VR_SYS4(__NR_utimensat, AT_FDCWD, host1, a2, AT_SYMLINK_NOFOLLOW));
    }

    case __NR_truncate:
        rc = vr_translate_path(AT_FDCWD, (const char *)a0, VR_RES_FOLLOW, host1, gcanon);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon)) OUT(-EROFS);
        OUT(VR_SYS2(__NR_truncate, host1, a1));

    case __NR_statfs: {
        if (!a0 || !a1) OUT(-EFAULT);
        rc = vr_translate_path(AT_FDCWD, (const char *)a0, VR_RES_FOLLOW, host1, NULL);
        if (rc < 0) OUT(rc);
        long r = VR_SYS2(__NR_statfs, host1, a1);
        if (r == 0 && vr_host_is_under_shm_or_tmp(host1))
            ((struct vr_statfs *)a1)->f_type = TMPFS_MAGIC;
        OUT(r);
    }

    case __NR_inotify_add_watch:
        rc = vr_translate_path(AT_FDCWD, (const char *)a1, VR_RES_FOLLOW, host1, NULL);
        if (rc < 0) OUT(rc);
        OUT(VR_SYS3(__NR_inotify_add_watch, a0, host1, a2));

    case __NR_name_to_handle_at: {
        int flags = (int)a4;
        if ((flags & AT_EMPTY_PATH) && a1 && ((const char *)a1)[0] == '\0')
            OUT(VR_SYS5(__NR_name_to_handle_at, a0, "", a2, a3, a4));
        enum vr_resolve_mode rmode = (flags & AT_SYMLINK_FOLLOW) ? VR_RES_FOLLOW : VR_RES_NOFOLLOW;
        rc = vr_translate_path((int)a0, (const char *)a1, rmode, host1, NULL);
        if (rc < 0) OUT(rc);
        OUT(VR_SYS5(__NR_name_to_handle_at, AT_FDCWD, host1, a2, a3, flags & ~AT_SYMLINK_FOLLOW));
    }

    case __NR_setxattr:
    case __NR_lsetxattr: {
        enum vr_resolve_mode rm = (nr == __NR_lsetxattr) ? VR_RES_NOFOLLOW : VR_RES_FOLLOW;
        rc = vr_translate_path(AT_FDCWD, (const char *)a0, rm, host1, gcanon);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon)) OUT(-EROFS);
        long r = VR_SYS5(__NR_lsetxattr, host1, a1, a2, a3, a4);
        if ((r == -EPERM || r == -EOPNOTSUPP) && g_cfg.id_mode != VR_ID_NONE &&
            a1 && vr_strncmp((const char *)a1, "security.", 9) == 0)
            OUT(0);
        OUT(r);
    }
    case __NR_getxattr:
    case __NR_lgetxattr: {
        enum vr_resolve_mode rm = (nr == __NR_lgetxattr) ? VR_RES_NOFOLLOW : VR_RES_FOLLOW;
        rc = vr_translate_path(AT_FDCWD, (const char *)a0, rm, host1, NULL);
        if (rc < 0) OUT(rc);
        OUT(VR_SYS4(__NR_lgetxattr, host1, a1, a2, a3));
    }
    case __NR_listxattr:
    case __NR_llistxattr: {
        enum vr_resolve_mode rm = (nr == __NR_llistxattr) ? VR_RES_NOFOLLOW : VR_RES_FOLLOW;
        rc = vr_translate_path(AT_FDCWD, (const char *)a0, rm, host1, NULL);
        if (rc < 0) OUT(rc);
        OUT(VR_SYS3(__NR_llistxattr, host1, a1, a2));
    }
    case __NR_removexattr:
    case __NR_lremovexattr: {
        enum vr_resolve_mode rm = (nr == __NR_lremovexattr) ? VR_RES_NOFOLLOW : VR_RES_FOLLOW;
        rc = vr_translate_path(AT_FDCWD, (const char *)a0, rm, host1, gcanon);
        if (rc < 0) OUT(rc);
        if (vr_guest_is_readonly(gcanon)) OUT(-EROFS);
        OUT(VR_SYS2(__NR_lremovexattr, host1, a1));
    }

    default:
        OUT(-ENOSYS);
    }

out:
    #undef OUT
    vr_arena_release(ar);
    return ret;
}

static long dispatch_syscall(int nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    if (vr_nr_is_enosys(nr))
        return -ENOSYS;

    switch (nr) {
    /* --- Core File & Metadata Operations --- */
    case __NR_openat:
        return handle_openat((int)a0, (const char *)a1, (int)a2, (mode_t)a3);

    case __NR_openat2:
        return handle_openat2((int)a0, (const char *)a1, (const struct vr_open_how *)a2, (size_t)a3);

    case __NR_newfstatat:
        return handle_newfstatat((int)a0, (const char *)a1, (struct vr_stat *)a2, (int)a3);

    case __NR_statx:
        return handle_statx((int)a0, (const char *)a1, (int)a2, (unsigned int)a3, (struct vr_statx *)a4);

    case __NR_fstat: {
        long r = sys_fstat((int)a0, (struct vr_stat *)a1);
        if (r == 0 && a1)
            spoof_stat_ids((struct vr_stat *)a1);
        return r;
    }

    case __NR_readlinkat:
        return handle_readlinkat((int)a0, (const char *)a1, (char *)a2, (size_t)a3);

    case __NR_faccessat:
    case __NR_faccessat2:
    case __NR_getcwd:
    case __NR_chdir:
    case __NR_chroot:
    case __NR_mkdirat:
    case __NR_mknodat:
    case __NR_unlinkat:
    case __NR_symlinkat:
    case __NR_linkat:
    case __NR_renameat:
    case __NR_renameat2:
    case __NR_fchownat:
    case __NR_fchmodat:
    case __NR_fchmodat2:
    case __NR_utimensat:
    case __NR_truncate:
    case __NR_statfs:
    case __NR_inotify_add_watch:
    case __NR_name_to_handle_at:
    case __NR_setxattr:
    case __NR_lsetxattr:
    case __NR_getxattr:
    case __NR_lgetxattr:
    case __NR_listxattr:
    case __NR_llistxattr:
    case __NR_removexattr:
    case __NR_lremovexattr:
        return dispatch_path_misc(nr, a0, a1, a2, a3, a4);

    case __NR_setxattrat:
    case __NR_getxattrat:
    case __NR_listxattrat:
    case __NR_removexattrat:
        return -ENOSYS;

    /* --- Exec & Process --- */
    case __NR_mmap: {
        void  *addr  = (void *)a0;
        size_t len   = (size_t)a1;
        int    prot  = (int)a2;
        int    flags = (int)a3;
        int    fd    = (int)a4;
        off_t  off   = (off_t)a5;

        if ((flags & MAP_SHARED) || (flags & MAP_ANONYMOUS) || !(prot & PROT_EXEC) || len == 0)
            return VR_SYS6(__NR_mmap, a0, a1, a2, a3, a4, a5);
        if (fd < 0)
            return -EBADF;
        struct vr_stat st;
        long sr = sys_fstat(fd, &st);
        if (sr < 0)
            return sr;
        if (!S_ISREG(st.st_mode))
            return VR_SYS6(__NR_mmap, a0, a1, a2, a3, a4, a5);

        int anon_flags = (flags | MAP_ANONYMOUS) & ~0x0800; /* strip MAP_DENYWRITE */
        void *m = sys_mmap(addr, len, PROT_READ | PROT_WRITE, anon_flags, -1, 0);
        if (vr_mmap_failed(m))
            return (long)m;

        size_t done = 0;
        while (done < len) {
            ssize_t r = sys_pread64(fd, (char *)m + done, len - done, off + (off_t)done);
            if (r < 0) {
                if (r == -EINTR)
                    continue;
                sys_munmap(m, len);
                return r;
            }
            if (r == 0)
                break;
            done += (size_t)r;
        }
        vr_sync_icache(m, len);
        long mp = sys_mprotect(m, len, prot);
        if (mp < 0) {
            sys_munmap(m, len);
            return mp;
        }
        return (long)m;
    }

    case __NR_execve:
        return vr_prepare_and_exec(AT_FDCWD, (const char *)a0,
                                   (char *const *)a1, (char *const *)a2, 0);

    case __NR_execveat:
        return vr_prepare_and_exec((int)a0, (const char *)a1,
                                   (char *const *)a2, (char *const *)a3, (int)a4);

    case __NR_uname: {
        if (!a0) return -EFAULT;
        long r = VR_SYS1(__NR_uname, a0);
        if (r == 0) {
            struct vr_utsname *u = (struct vr_utsname *)a0;
            vr_strlcpy(u->release, g_cfg.uname_release, sizeof(u->release));
            if (u->domainname[0] == '\0' || vr_strcmp(u->domainname, "(none)") == 0)
                vr_strlcpy(u->domainname, "localdomain", sizeof(u->domainname));
        }
        return r;
    }

    /* --- Sockets (AF_UNIX & Android NETLINK_ROUTE) --- */
    case __NR_socket:
        return vr_netlink_socket((int)a0, (int)a1, (int)a2);

    case __NR_bind:
    case __NR_connect:
        return handle_unix_sockaddr_call(nr, (int)a0, (const void *)a1, (socklen_t)a2, 0, 0, 0);

    case __NR_sendto:
        if (vr_netlink_is_fake((int)a0))
            return vr_netlink_sendto((int)a0, (const void *)a1, (size_t)a2, (int)a3,
                                     (const void *)a4, (socklen_t)a5);
        return handle_unix_sockaddr_call(__NR_sendto, (int)a0, (const void *)a4, (socklen_t)a5,
                                         a1, a2, a3);

    case __NR_sendmsg: {
        if (vr_netlink_is_fake((int)a0))
            return vr_netlink_sendmsg((int)a0, (const struct vr_msghdr *)a1, (int)a2);
        const struct vr_msghdr *m = (const struct vr_msghdr *)a1;
        if (!m)
            return VR_SYS3(__NR_sendmsg, a0, a1, a2);

        struct vr_sockaddr_un un_out;
        socklen_t new_len = 0;
        int dfd = -1;
        int pr = prepare_unix_sockaddr(m->msg_name, m->msg_namelen, false,
                                       &un_out, &new_len, &dfd, NULL);
        if (pr < 0)
            return pr;
        if (pr == 0)
            return VR_SYS3(__NR_sendmsg, a0, a1, a2);

        struct vr_msghdr mcopy = *m;
        mcopy.msg_name    = &un_out;
        mcopy.msg_namelen = new_len;
        long ret = VR_SYS3(__NR_sendmsg, a0, &mcopy, a2);
        if (dfd >= 0)
            sys_close(dfd);
        return ret;
    }

    case __NR_getsockname:
        if (vr_netlink_is_fake((int)a0))
            return vr_netlink_getsockname((int)a0, (void *)a1, (socklen_t *)a2);
        /* fall through */
    case __NR_getpeername:
        return handle_sockaddr_out_3or4(nr, a0, (void *)a1, (socklen_t *)a2, 0, false);

    case __NR_accept:
    case __NR_accept4: {
        /* Android Zygote seccomp blocks legacy __NR_accept (202) with -ENOSYS;
         * translate __NR_accept to __NR_accept4 (242) with flags=0. */
        long flags = (nr == __NR_accept) ? 0 : a3;
        return handle_sockaddr_out_3or4(__NR_accept4, a0, (void *)a1, (socklen_t *)a2, flags, true);
    }

    case __NR_recvfrom:
        return handle_recvfrom_sockaddr(a0, a1, a2, a3, (void *)a4, (socklen_t *)a5);

    case __NR_recvmsg:
        return handle_recvmsg_sockaddr(a0, (struct vr_msghdr *)a1, a2);

    case __NR_getsockopt: {
        long r = VR_SYS5(__NR_getsockopt, a0, a1, a2, a3, a4);
        if (r == 0 && g_cfg.id_mode != VR_ID_NONE &&
            (int)a1 == SOL_SOCKET && (int)a2 == SO_PEERCRED && a3 && a4 &&
            *(socklen_t *)a4 >= sizeof(struct vr_ucred)) {
            struct vr_ucred *uc = (struct vr_ucred *)a3;
            if (uc->uid == g_cfg.host_uid) uc->uid = 0;
            if (uc->gid == g_cfg.host_gid) uc->gid = 0;
        }
        return r;
    }

    /* --- Signal & Seccomp Virtualization --- */
    case __NR_rt_sigaction: {
        int sig = (int)a0;
        const struct vr_ksigaction *act = (const struct vr_ksigaction *)a1;
        struct vr_ksigaction *oact = (struct vr_ksigaction *)a2;
        size_t sz = (size_t)a3;
        if (sz != sizeof(vr_sigset_t))
            return -EINVAL;
        if (sig != SIGSYS) {
            if (!act)
                return VR_SYS4(__NR_rt_sigaction, sig, NULL, oact, sz);
            struct vr_ksigaction clean_act = *act;
            /* Never allow any signal handler's sa_mask to block SIGSYS; otherwise
             * any SECCOMP_RET_TRAP inside or chained from that handler force-kills! */
            clean_act.mask.sig[0] &= ~(1ULL << (SIGSYS - 1));
            return VR_SYS4(__NR_rt_sigaction, sig, &clean_act, oact, sz);
        }
        vr_sigset_t saved_mask = vr_spin_lock_irqsave(&g_proc.sig_lock);
        struct vr_ksigaction prev_sa = g_proc.guest_sigsys;
        if (act)
            g_proc.guest_sigsys = *act;
        if (oact)
            *oact = prev_sa;
        vr_spin_unlock_irqrestore(&g_proc.sig_lock, saved_mask);
        return 0;
    }

    case __NR_prctl: {
        int opt = (int)a0;
        if (opt == PR_GET_SECCOMP)
            return 0;
        if (opt == PR_SET_SECCOMP)
            return -EACCES;
        if (opt == PR_GET_NO_NEW_PRIVS)
            return 0;
        return VR_SYS5(__NR_prctl, a0, a1, a2, a3, a4);
    }

    /* --- Credentials --- */
    case __NR_getuid:
    case __NR_geteuid:
    case __NR_getgid:
    case __NR_getegid:
    case __NR_getresuid:
    case __NR_getresgid:
    case __NR_getgroups:
    case __NR_setgroups:
    case __NR_setuid:
    case __NR_setgid:
    case __NR_setreuid:
    case __NR_setregid:
    case __NR_setresuid:
    case __NR_setresgid:
    case __NR_setfsuid:
    case __NR_setfsgid:
    case __NR_capget:
    case __NR_capset:
    case __NR_fchown:
    case __NR_fchmod:
        if (g_cfg.id_mode == VR_ID_NONE)
            return VR_SYS6(nr, a0, a1, a2, a3, a4, a5);
        return dispatch_cred_syscall(nr, a0, a1, a2);

    default:
        /* Any unknown syscall caught here came from an outer Android seccomp
         * SECCOMP_RET_TRAP policy (e.g. blocked rseq / set_robust_list). */
        return -ENOSYS;
    }
}

/* Under SECCOMP_RET_TRAP -> SIGSYS, rt_sigreturn restores current->blocked from
 * uc->uc_sigmask upon handler exit. Therefore rt_sigprocmask MUST mutate
 * uc->uc_sigmask directly (otherwise rt_sigreturn reverts the mask and breaks
 * Go's runtime_BeforeFork SIGCHLD masking!). */
static long handle_sigsys_sigprocmask(struct vr_ucontext *uc, int how,
                                      const vr_sigset_t *nset,
                                      vr_sigset_t *oset, size_t sz) {
    if (sz != sizeof(vr_sigset_t))
        return -EINVAL;
    if (nset && how != SIG_BLOCK && how != SIG_UNBLOCK && how != SIG_SETMASK)
        return -EINVAL;

    vr_sigset_t prev = uc->uc_sigmask;
    prev.sig[0] &= ~(1ULL << (SIGSYS - 1));

    if (nset) {
        uint64_t v = nset->sig[0];
        if (how == SIG_BLOCK)
            uc->uc_sigmask.sig[0] |= v;
        else if (how == SIG_UNBLOCK)
            uc->uc_sigmask.sig[0] &= ~v;
        else if (how == SIG_SETMASK)
            uc->uc_sigmask.sig[0] = v;

        uc->uc_sigmask.sig[0] &= ~((1ULL << (SIGSYS - 1)) |
                                   (1ULL << (SIGKILL - 1)) |
                                   (1ULL << (SIGSTOP - 1)));
    }

    if (oset)
        *oset = prev;
    return 0;
}

/* Entry from kernel SECCOMP_RET_TRAP -> SIGSYS */
static void sigsys_handler(int sig, vr_siginfo_t *info, void *ucontext_raw) {
    (void)sig;
    struct vr_ucontext *uc = (struct vr_ucontext *)ucontext_raw;

    if (!info || info->si_code != SYS_SECCOMP)
        return;

    uintptr_t pc = (uintptr_t)uc->uc_mcontext.pc;
    /* Safety net: if a gate syscall re-issued by vroot hit an outer Android
     * seccomp filter, return -ENOSYS cleanly instead of recursing! */
    if (pc >= (uintptr_t)__vr_gate_start && pc <= (uintptr_t)__vr_gate_end) {
        uc->uc_mcontext.regs[0] = (uint64_t)(long)-ENOSYS;
        return;
    }

    /* Always keep SIGSYS unblocked in restored guest context */
    uc->uc_sigmask.sig[0] &= ~(1ULL << (SIGSYS - 1));

    int nr = info->vr_si_syscall;
    long r;
    if (nr == __NR_rt_sigprocmask) {
        r = handle_sigsys_sigprocmask(uc,
                                      (int)uc->uc_mcontext.regs[0],
                                      (const vr_sigset_t *)uc->uc_mcontext.regs[1],
                                      (vr_sigset_t *)uc->uc_mcontext.regs[2],
                                      (size_t)uc->uc_mcontext.regs[3]);
    } else {
        r = dispatch_syscall(nr,
                             (long)uc->uc_mcontext.regs[0],
                             (long)uc->uc_mcontext.regs[1],
                             (long)uc->uc_mcontext.regs[2],
                             (long)uc->uc_mcontext.regs[3],
                             (long)uc->uc_mcontext.regs[4],
                             (long)uc->uc_mcontext.regs[5]);
    }
    uc->uc_mcontext.regs[0] = (uint64_t)r;
}

int vr_install_sigsys_handler(void) {
    struct vr_ksigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.handler  = (void *)sigsys_handler;
    sa.flags    = SA_SIGINFO | SA_RESTORER | SA_NODEFER | SA_ONSTACK;
    sa.restorer = (void *)vr_sigrestore;
    /* Mask only SIGURG (23, Go async preemption) during SIGSYS entry while keeping
     * SIGINT/SIGTERM/SIGALRM/SIGUSR* unmasked so blocking FIFO/socket syscalls
     * remain interruptible; -ffixed-x28 preserves Go's g register everywhere. */
    sa.mask.sig[0] = (1ULL << (23 - 1));

    int r = (int)VR_SYS4(__NR_rt_sigaction, SIGSYS, &sa, NULL, sizeof(vr_sigset_t));
    if (r < 0)
        return r;

    /* Ensure SIGSYS starts unblocked even if an outer launcher had it masked */
    vr_sigset_t unblk = { .sig = { (1ULL << (SIGSYS - 1)) } };
    VR_SYS4(__NR_rt_sigprocmask, SIG_UNBLOCK, &unblk, NULL, sizeof(vr_sigset_t));
    return 0;
}
