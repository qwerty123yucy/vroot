#ifndef VROOT_H
#define VROOT_H

#include "vr_types.h"
#include "vr_syscall.h"
#include "vr_str.h"

/* Fake user identity mode */
enum vr_id_mode {
    VR_ID_NONE       = 0, /* Real host UID/GID */
    VR_ID_FAST       = 1, /* Fake uid/gid + statx/newfstatat uid rewrite, fstat untrapped */
    VR_ID_STRICT     = 2, /* Also trap fstat(fd) to rewrite st_uid/st_gid (for dpkg/apt) */
};

struct vr_bind {
    char     guest[VR_BIND_PATH_MAX];
    char     host[VR_BIND_PATH_MAX];
    uint16_t guest_len;
    uint16_t host_len;
    bool     readonly;
};

/* Magic token passed across real kernel execve via unlinked memfd */
#define VR_HANDOFF_MAGIC   0x56524f4f54484433ULL /* "VROOTHD3" */
#define VR_ENV_HANDOFF_KEY "__VROOT_HANDOFF_FD="

struct vr_cred {
    uid_t    ruid, euid, suid, fsuid;
    gid_t    rgid, egid, sgid, fsgid;
    uint32_t caps_effective;
    bool     keep_caps;
};

/* Immutable per-container configuration (populated once, inherited via handoff) */
struct vr_config {
    char            rootfs[VR_PATH_MAX];
    char            l2s_dir[VR_PATH_MAX];
    char            self_exe[VR_PATH_MAX];
    char            shm_host[VR_PATH_MAX];
    char            uname_release[65];
    uint16_t        rootfs_len;
    uint16_t        l2s_len;
    uint16_t        nbinds;
    enum vr_id_mode id_mode;
    uid_t           host_uid;
    gid_t           host_gid;
    bool            enable_l2s;
    bool            force_l2s;
    bool            enable_proc;
    bool            enable_dev;
    bool            force_fake_netlink;
    bool            anon_exec_fallback;
    bool            verbose;
    struct vr_bind  binds[VR_MAX_BINDS];
};

/* Handoff payload written to anonymous memfd before real kernel execve(self_exe) */
struct vr_exec_handoff {
    uint64_t         magic;
    int              elf_fd;
    int              interp_fd;
    char             host_elf[VR_PATH_MAX];
    char             guest_exe[VR_PATH_MAX];
    struct vr_cred   cred;
    struct vr_config cfg;
};

/* Mutable per-process state */
struct vr_proc_state {
    volatile pid_t      init_pid;
    void               *dontfork_page;
    size_t              page_size;
    char                host_exe[VR_PATH_MAX];
    char                guest_exe[VR_PATH_MAX];
    volatile uint32_t   cred_seq;
    volatile uint32_t   has_vf_cred;
    vr_spinlock_t       cred_lock;
    struct vr_cred      cred;
    vr_spinlock_t       sig_lock;
    struct vr_ksigaction guest_sigsys;
};

/* Lockless async-signal-reentrant path scratch arena (keeps stack frames < 2 KiB
 * for Go 32 KiB g0 sigaltstack and glibc posix_spawn vfork stacks) */
struct vr_arena {
    int  slot_idx; /* 0..31 pool slot, or -1 if mmap fallback */
    char small[3][256];
    char buf[6][VR_PATH_MAX];
};
struct vr_arena *vr_arena_acquire(void);
void             vr_arena_release(struct vr_arena *a);

extern struct vr_config     g_cfg;
extern struct vr_proc_state g_proc;

/* seccomp.c */
int  vr_install_seccomp(void);
bool vr_nr_is_enosys(long nr);

/* vfs.c */
enum vr_resolve_mode {
    VR_RES_FOLLOW       = 0, /* Dereference final symlink; fast -ENOENT return */
    VR_RES_NOFOLLOW     = 1, /* Keep final symlink (lstat, readlink, unlink, rename) */
    VR_RES_CREATE       = 2, /* Final component need not exist; keep final symlink */
    VR_RES_FOLLOW_CREAT = 3, /* Follow final symlink even if dangling (open O_CREAT) */
};

void vr_proc_arm_dontfork(void);
bool vr_in_vfork_child(void);
void vr_vfs_init(void);
void vr_dircache_invalidate_all(void);
int  vr_translate_path(int dirfd, const char *guest_in, enum vr_resolve_mode mode,
                       char out_host[VR_PATH_MAX], char out_guest[VR_PATH_MAX]);
int  vr_detranslate_path(const char *host_path, char out_guest[VR_PATH_MAX]);
bool vr_guest_is_readonly(const char *guest_canon);
bool vr_host_is_under_shm_or_tmp(const char *host_path);
bool vr_is_virtual_dev_leaf(const char *name);
long vr_retry_with_dac_override(const char *host_path, bool is_dir_op,
                                long (*op)(const char *path, void *ctx), void *ctx);

/* l2s.c */
bool vr_is_l2s_target(const char *link_target);
int  vr_l2s_resolve_target(const char *link_target,
                           char interm_out[VR_PATH_MAX],
                           char backing_out[VR_PATH_MAX],
                           char scratch[VR_PATH_MAX],
                           uint32_t *nlink_out);
int  vr_l2s_stat_fixup(const char *host_path, struct vr_stat *st);
int  vr_l2s_statx_fixup(const char *host_path, unsigned int mask, struct vr_statx *stx);
long vr_l2s_linkat(const char *old_host, const char *new_host);
void vr_l2s_pre_unlink(const char *host_path, char saved_interm[VR_PATH_MAX]);
void vr_l2s_post_unlink(const char saved_interm[VR_PATH_MAX]);

/* procfs.c */
int  vr_proc_readlink(const char *guest_canon, char *buf, size_t bufsz);
int  vr_proc_open_intercept(const char *guest_canon, int flags, int *out_fd);
bool vr_proc_stat_intercept(const char *guest_canon, struct vr_stat *st);

/* netlink.c */
void vr_netlink_init(void);
long vr_netlink_socket(int domain, int type, int protocol);
bool vr_netlink_is_fake(int fd);
long vr_netlink_bind(int fd, const void *addr, socklen_t addrlen);
long vr_netlink_getsockname(int fd, void *addr, socklen_t *addrlen);
void vr_netlink_fix_recvfrom(int fd, void *addr, socklen_t *addrlen);
long vr_netlink_sendto(int fd, const void *buf, size_t len, int flags,
                       const void *dest, socklen_t addrlen);
long vr_netlink_sendmsg(int fd, const struct vr_msghdr *msg, int flags);

/* elf.c */
int  vr_prepare_and_exec(int dirfd, const char *guest_path,
                         char *const argv[], char *const envp[], int flags);
void vr_complete_handoff_and_jump(uintptr_t raw_sp, int handoff_fd) __attribute__((noreturn));

/* trap.c */
int  vr_install_sigsys_handler(void);
struct vr_cred vr_get_current_cred(void);

/* Async-signal-safe spinlock wrapper: masks all maskable async signals (while
 * keeping SIGSYS and synchronous fault signals unmasked) before acquiring a
 * spinlock or entering a seqlock writer critical section, preventing same-thread
 * nested SIGSYS self-deadlock when a guest async signal arrives mid-update. */
static inline vr_sigset_t vr_spin_lock_irqsave(vr_spinlock_t *lk) {
    vr_sigset_t block, saved;
    block.sig[0] = ~((1ULL << (SIGSYS - 1)) | (1ULL << (SIGILL - 1)) |
                     (1ULL << (SIGTRAP - 1)) | (1ULL << (SIGBUS - 1)) |
                     (1ULL << (SIGFPE - 1)) | (1ULL << (SIGSEGV - 1)));
    saved.sig[0] = 0;
    VR_SYS4(__NR_rt_sigprocmask, SIG_BLOCK, &block, &saved, sizeof(vr_sigset_t));
    vr_spin_lock(lk);
    return saved;
}

static inline void vr_spin_unlock_irqrestore(vr_spinlock_t *lk, vr_sigset_t saved) {
    vr_spin_unlock(lk);
    saved.sig[0] &= ~(1ULL << (SIGSYS - 1));
    VR_SYS4(__NR_rt_sigprocmask, SIG_SETMASK, &saved, NULL, sizeof(vr_sigset_t));
}

#endif /* VROOT_H */
