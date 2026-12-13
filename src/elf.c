/* src/elf.c — File-backed ELF64 loader, #! shebang resolver, and atomic
 * real-kernel execve handoff.
 *
 * Key invariant:
 *   vr_prepare_and_exec() performs ALL path translation, permission checks,
 *   shebang expansion, and ELF/PT_INTERP header validation WITHOUT mutating
 *   any shared process memory (safe under vfork / CLONE_VM). Only after both
 *   the target ELF and its dynamic linker are confirmed valid does it write
 *   a handoff memfd and invoke real kernel execve(g_cfg.self_exe).
 */
#include "vroot.h"

#define VR_PIE_MAIN_BASE    0x4000000000UL /* 256 GiB */
#define VR_PIE_INTERP_BASE  0x4800000000UL /* 288 GiB */
#define VR_SHEBANG_MAX      6

struct elf_loaded {
    uintptr_t load_base;
    uintptr_t entry;
    uintptr_t phdr_vaddr;
    uint16_t  phent;
    uint16_t  phnum;
    bool      has_interp;
    char      interp[VR_PATH_MAX];
};

static inline uintptr_t align_down(uintptr_t v, size_t a) {
    return v & ~(uintptr_t)(a - 1);
}
static inline uintptr_t align_up(uintptr_t v, size_t a) {
    return (v + (a - 1)) & ~(uintptr_t)(a - 1);
}

static bool hits_vroot_image(uintptr_t lo, uintptr_t hi) {
    size_t pgsz = g_proc.page_size ? g_proc.page_size : 4096;
    uintptr_t vlo = (uintptr_t)__vr_image_start - pgsz;
    uintptr_t vhi = (uintptr_t)__vr_image_end;
    return lo < vhi && hi > vlo;
}

static int pread_exact(int fd, void *buf, size_t n, off_t off) {
    size_t done = 0;
    while (done < n) {
        ssize_t r = sys_pread64(fd, (char *)buf + done, n - done, off + (off_t)done);
        if (r < 0) {
            if (r == -EINTR)
                continue;
            return (int)r;
        }
        if (r == 0)
            return -ENOEXEC;
        done += (size_t)r;
    }
    return 0;
}

/* Validate an already-open ELF64 AArch64 FD and extract PT_INTERP (side-effect-free).
 * Caller retains ownership of fd regardless of return value. */
static int probe_elf_fd(int fd, char interp_out[VR_PATH_MAX],
                        bool *has_interp_out, struct vr_stat *st_out) {
    struct vr_stat st;
    int rc = (int)sys_fstat(fd, &st);
    if (rc < 0)
        return rc;
    if (!S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0)
        return -EACCES;
    if (st_out)
        *st_out = st;

    vr_elf64_ehdr eh;
    rc = pread_exact(fd, &eh, sizeof(eh), 0);
    if (rc < 0)
        return -ENOEXEC;
    if (eh.e_ident[0] != ELFMAG0 || eh.e_ident[1] != ELFMAG1 ||
        eh.e_ident[2] != ELFMAG2 || eh.e_ident[3] != ELFMAG3 ||
        eh.e_ident[4] != ELFCLASS64 || eh.e_ident[5] != ELFDATA2LSB ||
        eh.e_machine != EM_AARCH64 ||
        (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) ||
        eh.e_phentsize != sizeof(vr_elf64_phdr) ||
        eh.e_phnum == 0 || eh.e_phnum > 64) {
        return -ENOEXEC;
    }

    *has_interp_out = false;
    interp_out[0] = '\0';

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;
    vr_elf64_phdr *phs = (vr_elf64_phdr *)ar->buf[0]; /* 64 * 56 = 3584 <= 4096 */
    rc = pread_exact(fd, phs, (size_t)eh.e_phnum * sizeof(vr_elf64_phdr), (off_t)eh.e_phoff);
    if (rc < 0) {
        vr_arena_release(ar);
        return -ENOEXEC;
    }

    bool saw_load = false;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (phs[i].p_type == PT_LOAD && phs[i].p_memsz > 0) {
            saw_load = true;
            if (eh.e_type == ET_EXEC &&
                hits_vroot_image(phs[i].p_vaddr, phs[i].p_vaddr + phs[i].p_memsz)) {
                vr_arena_release(ar);
                return -ENOEXEC;
            }
        } else if (phs[i].p_type == PT_INTERP) {
            if (phs[i].p_filesz < 2 || phs[i].p_filesz >= VR_PATH_MAX) {
                vr_arena_release(ar);
                return -ENOEXEC;
            }
            rc = pread_exact(fd, interp_out, phs[i].p_filesz, (off_t)phs[i].p_offset);
            if (rc < 0) {
                vr_arena_release(ar);
                return -ENOEXEC;
            }
            interp_out[phs[i].p_filesz - 1] = '\0';
            *has_interp_out = true;
        }
    }

    vr_arena_release(ar);
    return saw_load ? 0 : -ENOEXEC;
}

/* Open host_path read-only and check #! shebang in a single open (no TOCTOU).
 * Returns 1 if shebang parsed (fd closed), 0 if not a script (*out_fd populated), <0 on error. */
static int open_and_check_shebang(const char *open_path, char interp[256],
                                  char opt_arg[256], int *out_fd) {
    *out_fd = -1;
    long fd = sys_openat(AT_FDCWD, open_path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0)
        return (int)fd;

    struct vr_stat st;
    if (sys_fstat((int)fd, &st) < 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0) {
        sys_close((int)fd);
        return -EACCES;
    }

    char line[256];
    ssize_t n = sys_pread64((int)fd, line, sizeof(line) - 1, 0);
    if (n < 2 || line[0] != '#' || line[1] != '!') {
        *out_fd = (int)fd;
        return 0;
    }
    sys_close((int)fd);

    line[n] = '\0';
    char *nl = vr_strchr(line, '\n');
    if (nl)
        *nl = '\0';
    size_t len = vr_strlen(line);
    if (len > 0 && line[len - 1] == '\r')
        line[--len] = '\0';

    char *p = line + 2;
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '\0')
        return -ENOEXEC;

    char *ip_start = p;
    while (*p && *p != ' ' && *p != '\t')
        p++;
    if (*p)
        *p++ = '\0';
    vr_strlcpy(interp, ip_start, 256);

    while (*p == ' ' || *p == '\t')
        p++;
    /* Trim trailing whitespace from optional argument */
    char *arg_end = p + vr_strlen(p);
    while (arg_end > p && (arg_end[-1] == ' ' || arg_end[-1] == '\t'))
        *--arg_end = '\0';
    vr_strlcpy(opt_arg, p, 256);
    return 1;
}

static int dup_high_fd(int fd) {
    struct vr_rlimit rl = { 1024, 1024 };
    VR_SYS4(__NR_prlimit64, 0, RLIMIT_NOFILE, NULL, &rl);
    int target = 700;
    if (rl.rlim_cur < 800 && rl.rlim_cur > 64)
        target = (int)(rl.rlim_cur - 16);
    long hi = VR_SYS3(__NR_fcntl, fd, F_DUPFD, target);
    if (hi < 0)
        hi = VR_SYS3(__NR_fcntl, fd, F_DUPFD, 32);
    if (hi >= 0) {
        /* Ensure FD_CLOEXEC is CLEAR so handoff survives real kernel execve */
        VR_SYS3(__NR_fcntl, (int)hi, F_SETFD, 0);
        sys_close(fd);
        return (int)hi;
    }
    VR_SYS3(__NR_fcntl, fd, F_SETFD, 0);
    return fd;
}

int vr_prepare_and_exec(int dirfd, const char *guest_path,
                        char *const argv[], char *const envp[], int flags) {
    if (!guest_path)
        return -EFAULT;

    /* Allocate 256 KiB anonymous scratch region upfront so ALL path buffers
     * live off the stack (safe on 32 KiB posix_spawn vfork & Go g0 stacks!) */
    const size_t scratch_sz = 256 * 1024;
    uint8_t *scratch = (uint8_t *)sys_mmap(NULL, scratch_sz, PROT_READ | PROT_WRITE,
                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (scratch == MAP_FAILED)
        return -ENOMEM;

    size_t sp_off = 0;
    #define SCRATCH_ALLOC(sz) ({ \
        size_t _aligned = align_up((sz), 8); \
        void *_p = (sp_off + _aligned <= scratch_sz) ? (scratch + sp_off) : NULL; \
        if (_p) sp_off += _aligned; \
        _p; \
    })

    char *host_elf     = (char *)SCRATCH_ALLOC(VR_PATH_MAX);
    char *canon_guest  = (char *)SCRATCH_ALLOC(VR_PATH_MAX);
    char *interp_guest = (char *)SCRATCH_ALLOC(VR_PATH_MAX);
    char *host_interp  = (char *)SCRATCH_ALLOC(VR_PATH_MAX);
    char *canon_interp = (char *)SCRATCH_ALLOC(VR_PATH_MAX);
    char *dummy_interp = (char *)SCRATCH_ALLOC(VR_PATH_MAX);

    char fd_open_path[64];
    bool use_fd_open_path = false;
    if ((flags & AT_EMPTY_PATH) && guest_path[0] == '\0') {
        if (dirfd < 0) {
            sys_munmap(scratch, scratch_sz);
            return -EBADF;
        }
        vr_snprintf(fd_open_path, sizeof(fd_open_path), "/proc/self/fd/%d", dirfd);
        use_fd_open_path = true;
        ssize_t rl = sys_readlinkat(AT_FDCWD, fd_open_path, interp_guest, VR_PATH_MAX - 1);
        if (rl > 0) {
            interp_guest[rl] = '\0';
            vr_strlcpy(host_elf, interp_guest, VR_PATH_MAX);
            vr_detranslate_path(interp_guest, canon_guest);
        } else {
            vr_strlcpy(host_elf, fd_open_path, VR_PATH_MAX);
            vr_strlcpy(canon_guest, "/proc/self/exe", VR_PATH_MAX);
        }
    } else {
        enum vr_resolve_mode rmode = (flags & AT_SYMLINK_NOFOLLOW) ? VR_RES_NOFOLLOW : VR_RES_FOLLOW;
        int rc = vr_translate_path(dirfd, guest_path, rmode, host_elf, canon_guest);
        if (rc < 0) {
            sys_munmap(scratch, scratch_sz);
            return rc;
        }
    }

    /* Copy initial argv pointers */
    int argc = 0;
    if (argv) {
        while (argv[argc] && argc < 16384)
            argc++;
    }
    char **cur_argv = (char **)SCRATCH_ALLOC((size_t)(argc + 2) * sizeof(char *));
    if (!cur_argv) {
        sys_munmap(scratch, scratch_sz);
        return -E2BIG;
    }
    if (argc == 0) {
        char *gcopy = (char *)SCRATCH_ALLOC(vr_strlen(guest_path) + 1);
        if (!gcopy) { sys_munmap(scratch, scratch_sz); return -E2BIG; }
        vr_strlcpy(gcopy, guest_path, vr_strlen(guest_path) + 1);
        cur_argv[0] = gcopy;
        cur_argv[1] = NULL;
        argc = 1;
    } else {
        for (int i = 0; i < argc; i++)
            cur_argv[i] = argv[i];
        cur_argv[argc] = NULL;
    }

    int elf_fd = -1;
    const char *orig_script_arg = guest_path;
    for (int depth = 0; depth <= VR_SHEBANG_MAX; depth++) {
        char sb_interp[256], sb_arg[256];
        const char *open_path = (depth == 0 && use_fd_open_path) ? fd_open_path : host_elf;
        int sb = open_and_check_shebang(open_path, sb_interp, sb_arg, &elf_fd);
        if (sb < 0) {
            sys_munmap(scratch, scratch_sz);
            return sb;
        }
        if (sb == 0)
            break;
        if (depth == VR_SHEBANG_MAX) {
            sys_munmap(scratch, scratch_sz);
            return -ELOOP;
        }

        int extra = sb_arg[0] ? 2 : 1;
        int new_argc = extra + argc;
        char **next_argv = (char **)SCRATCH_ALLOC((size_t)(new_argc + 1) * sizeof(char *));
        char *ip_copy = (char *)SCRATCH_ALLOC(vr_strlen(sb_interp) + 1);
        char *sc_copy = (char *)SCRATCH_ALLOC(vr_strlen(orig_script_arg) + 1);
        char *ar_copy = sb_arg[0] ? (char *)SCRATCH_ALLOC(vr_strlen(sb_arg) + 1) : NULL;
        if (!next_argv || !ip_copy || !sc_copy || (sb_arg[0] && !ar_copy)) {
            sys_munmap(scratch, scratch_sz);
            return -E2BIG;
        }
        vr_strlcpy(ip_copy, sb_interp, vr_strlen(sb_interp) + 1);
        vr_strlcpy(sc_copy, orig_script_arg, vr_strlen(orig_script_arg) + 1);

        int k = 0;
        next_argv[k++] = ip_copy;
        if (ar_copy) {
            vr_strlcpy(ar_copy, sb_arg, vr_strlen(sb_arg) + 1);
            next_argv[k++] = ar_copy;
        }
        next_argv[k++] = sc_copy;
        for (int i = 1; i < argc; i++)
            next_argv[k++] = cur_argv[i];
        next_argv[k] = NULL;

        cur_argv = next_argv;
        argc = k;
        orig_script_arg = ip_copy;

        int rc = vr_translate_path(AT_FDCWD, sb_interp, VR_RES_FOLLOW, host_elf, canon_guest);
        if (rc < 0) {
            sys_munmap(scratch, scratch_sz);
            return rc;
        }
    }

    /* Validate target ELF + PT_INTERP on the already-open FDs before committing
     * to kernel execve, eliminating path TOCTOU between validation and mapping. */
    bool has_interp = false;
    struct vr_stat elf_st;
    int interp_fd = -1;
    int rc = probe_elf_fd(elf_fd, interp_guest, &has_interp, &elf_st);
    if (rc < 0) {
        sys_close(elf_fd);
        sys_munmap(scratch, scratch_sz);
        return rc;
    }
    if (has_interp) {
        bool dummy_has = false;
        rc = vr_translate_path(AT_FDCWD, interp_guest, VR_RES_FOLLOW, host_interp, canon_interp);
        if (rc < 0) {
            sys_close(elf_fd);
            sys_munmap(scratch, scratch_sz);
            return rc;
        }
        long ifd = sys_openat(AT_FDCWD, host_interp, O_RDONLY | O_CLOEXEC, 0);
        if (ifd < 0) {
            sys_close(elf_fd);
            sys_munmap(scratch, scratch_sz);
            return (int)ifd;
        }
        interp_fd = (int)ifd;
        rc = probe_elf_fd(interp_fd, dummy_interp, &dummy_has, NULL);
        if (rc < 0) {
            sys_close(interp_fd);
            sys_close(elf_fd);
            sys_munmap(scratch, scratch_sz);
            return rc;
        }
    }

    /* Prepare handoff payload in anonymous memfd + promote pinned read-only FDs */
    long raw_mfd = VR_SYS2(__NR_memfd_create, "vroot_hd", 0);
    if (raw_mfd < 0) {
        if (interp_fd >= 0) sys_close(interp_fd);
        sys_close(elf_fd);
        sys_munmap(scratch, scratch_sz);
        return (int)raw_mfd;
    }
    int handoff_fd = dup_high_fd((int)raw_mfd);
    elf_fd = dup_high_fd(elf_fd);
    if (interp_fd >= 0)
        interp_fd = dup_high_fd(interp_fd);

    struct vr_exec_handoff *hd = (struct vr_exec_handoff *)SCRATCH_ALLOC(sizeof(*hd));
    if (!hd) {
        if (interp_fd >= 0) sys_close(interp_fd);
        sys_close(elf_fd);
        sys_close(handoff_fd);
        sys_munmap(scratch, scratch_sz);
        return -ENOMEM;
    }
    memset(hd, 0, sizeof(*hd));
    hd->magic = VR_HANDOFF_MAGIC;
    hd->elf_fd = elf_fd;
    hd->interp_fd = interp_fd;
    vr_strlcpy(hd->host_elf, host_elf, sizeof(hd->host_elf));
    vr_strlcpy(hd->guest_exe, canon_guest, sizeof(hd->guest_exe));
    hd->cred = vr_get_current_cred();
    hd->cred.keep_caps = false;
    if (g_cfg.id_mode != VR_ID_NONE) {
        if (elf_st.st_mode & S_ISUID) {
            hd->cred.euid = 0;
            hd->cred.suid = 0;
            hd->cred.fsuid = 0;
            hd->cred.caps_effective = 0xffffffffU;
        }
        if (elf_st.st_mode & S_ISGID) {
            hd->cred.egid = 0;
            hd->cred.sgid = 0;
            hd->cred.fsgid = 0;
        }
    }
    hd->cfg = g_cfg;

    size_t written = 0;
    while (written < sizeof(*hd)) {
        ssize_t w = sys_write(handoff_fd, (const char *)hd + written, sizeof(*hd) - written);
        if (w <= 0) {
            if (interp_fd >= 0) sys_close(interp_fd);
            sys_close(elf_fd);
            sys_close(handoff_fd);
            sys_munmap(scratch, scratch_sz);
            return w < 0 ? (int)w : -EIO;
        }
        written += (size_t)w;
    }

    /* Build final_envp with trailing __VROOT_HANDOFF_FD=<fd> */
    int envc = 0;
    if (envp) {
        while (envp[envc] && envc < 16384)
            envc++;
    }
    char **final_envp = (char **)SCRATCH_ALLOC((size_t)(envc + 2) * sizeof(char *));
    char *hd_env = (char *)SCRATCH_ALLOC(48);
    if (!final_envp || !hd_env) {
        if (interp_fd >= 0) sys_close(interp_fd);
        sys_close(elf_fd);
        sys_close(handoff_fd);
        sys_munmap(scratch, scratch_sz);
        return -E2BIG;
    }
    int out_e = 0;
    size_t key_len = vr_strlen(VR_ENV_HANDOFF_KEY);
    for (int i = 0; i < envc; i++) {
        if (vr_strncmp(envp[i], VR_ENV_HANDOFF_KEY, key_len) == 0)
            continue;
        final_envp[out_e++] = envp[i];
    }
    vr_snprintf(hd_env, 48, "%s%d", VR_ENV_HANDOFF_KEY, handoff_fd);
    final_envp[out_e++] = hd_env;
    final_envp[out_e] = NULL;

    /* Real kernel execve into self_exe: kernel handles de_thread, vfork wakeup,
     * FD_CLOEXEC, signal/timer/rseq reset, and sets /proc/self/cmdline! */
    long eret = VR_SYS3(__NR_execve, g_cfg.self_exe, cur_argv, final_envp);

    if (interp_fd >= 0) sys_close(interp_fd);
    sys_close(elf_fd);
    sys_close(handoff_fd);
    sys_munmap(scratch, scratch_sz);
    return (int)eret;
    #undef SCRATCH_ALLOC
}

static int pread_upto_eof(int fd, void *buf, size_t max_len, off_t off) {
    size_t done = 0;
    while (done < max_len) {
        ssize_t r = sys_pread64(fd, (char *)buf + done, max_len - done, off + (off_t)done);
        if (r < 0) {
            if (r == -EINTR)
                continue;
            return (int)r;
        }
        if (r == 0)
            break;
        done += (size_t)r;
    }
    return 0;
}

/* File-backed PT_LOAD mapper operating directly on a pinned read-only FD (with
 * automatic anonymous execmem fallback if host SELinux denies file PROT_EXEC).
 * Caller owns and closes fd. */
static int map_elf_fd(int fd, uintptr_t pie_hint, struct elf_loaded *out) {
    memset(out, 0, sizeof(*out));
    if (fd < 0)
        return -EBADF;

    vr_elf64_ehdr eh;
    int rc = pread_exact(fd, &eh, sizeof(eh), 0);
    if (rc < 0)
        return rc;

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;
    vr_elf64_phdr *phs = (vr_elf64_phdr *)ar->buf[0];
    rc = pread_exact(fd, phs, (size_t)eh.e_phnum * sizeof(vr_elf64_phdr), (off_t)eh.e_phoff);
    if (rc < 0) {
        vr_arena_release(ar);
        return rc;
    }

    size_t pgsz = g_proc.page_size;
    uintptr_t min_vaddr = ~(uintptr_t)0;
    uintptr_t max_vaddr = 0;

    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (phs[i].p_type == PT_LOAD && phs[i].p_memsz > 0) {
            uintptr_t lo = align_down(phs[i].p_vaddr, pgsz);
            uintptr_t hi = align_up(phs[i].p_vaddr + phs[i].p_memsz, pgsz);
            if (lo < min_vaddr) min_vaddr = lo;
            if (hi > max_vaddr) max_vaddr = hi;
        } else if (phs[i].p_type == PT_INTERP && phs[i].p_filesz >= 2 && phs[i].p_filesz < VR_PATH_MAX) {
            if (pread_exact(fd, out->interp, phs[i].p_filesz, (off_t)phs[i].p_offset) == 0) {
                out->interp[phs[i].p_filesz - 1] = '\0';
                out->has_interp = true;
            }
        }
    }

    uintptr_t load_bias = 0;
    if (eh.e_type == ET_DYN) {
        size_t total_span = max_vaddr - min_vaddr;
        void *resv = sys_mmap((void *)pie_hint, total_span, PROT_NONE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (resv == MAP_FAILED) {
            vr_arena_release(ar);
            return -ENOMEM;
        }
        load_bias = (uintptr_t)resv - min_vaddr;
        out->load_base = (uintptr_t)resv;
    } else {
        out->load_base = min_vaddr;
    }

    uintptr_t pt_phdr_vaddr = 0;
    uintptr_t fallback_phdr = 0;

    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        const vr_elf64_phdr *ph = &phs[i];
        if (ph->p_type == PT_PHDR) {
            pt_phdr_vaddr = load_bias + ph->p_vaddr;
            continue;
        }
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0)
            continue;

        if (eh.e_phoff >= ph->p_offset && eh.e_phoff < ph->p_offset + ph->p_filesz)
            fallback_phdr = load_bias + ph->p_vaddr + (eh.e_phoff - ph->p_offset);

        uintptr_t seg_start = align_down(load_bias + ph->p_vaddr, pgsz);
        off_t     file_off  = (off_t)align_down(ph->p_offset, pgsz);
        uintptr_t delta     = (load_bias + ph->p_vaddr) - seg_start;
        size_t    filesz_pg = ph->p_filesz ? align_up(ph->p_filesz + delta, pgsz) : 0;
        size_t    memsz_pg  = align_up(ph->p_memsz + delta, pgsz);

        int prot = 0;
        if (ph->p_flags & PF_R) prot |= PROT_READ;
        if (ph->p_flags & PF_W) prot |= PROT_WRITE;
        if (ph->p_flags & PF_X) prot |= PROT_EXEC;

        bool need_bss_pad = (ph->p_memsz > ph->p_filesz) && (ph->p_filesz > 0);
        int map_prot = (need_bss_pad && !(prot & PROT_WRITE)) ? (prot | PROT_WRITE) : prot;

        if (filesz_pg > 0) {
            bool use_anon_exec = g_cfg.anon_exec_fallback && ((map_prot & PROT_EXEC) != 0);
            void *m = MAP_FAILED;
            if (!use_anon_exec) {
                m = sys_mmap((void *)seg_start, filesz_pg, map_prot,
                             MAP_PRIVATE | MAP_FIXED, fd, file_off);
                if (vr_mmap_failed(m) && ((map_prot & PROT_EXEC) != 0) &&
                    ((long)m == -EACCES || (long)m == -EPERM)) {
                    use_anon_exec = true;
                }
            }
            if (use_anon_exec) {
                m = sys_mmap((void *)seg_start, filesz_pg, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                if (vr_mmap_failed(m)) {
                    vr_arena_release(ar);
                    return (int)(long)m;
                }
                if (pread_upto_eof(fd, (void *)seg_start, filesz_pg, file_off) < 0) {
                    vr_arena_release(ar);
                    return -EIO;
                }
                if (need_bss_pad) {
                    uintptr_t bss_lo = load_bias + ph->p_vaddr + ph->p_filesz;
                    uintptr_t bss_hi = seg_start + filesz_pg;
                    if (bss_hi > bss_lo)
                        memset((void *)bss_lo, 0, bss_hi - bss_lo);
                }
                vr_sync_icache((void *)seg_start, filesz_pg);
                if (sys_mprotect((void *)seg_start, filesz_pg, prot) < 0) {
                    vr_arena_release(ar);
                    return -EACCES;
                }
            } else {
                if (vr_mmap_failed(m)) {
                    vr_arena_release(ar);
                    return -ENOMEM;
                }
                if (need_bss_pad) {
                    uintptr_t bss_lo = load_bias + ph->p_vaddr + ph->p_filesz;
                    uintptr_t bss_hi = seg_start + filesz_pg;
                    if (bss_hi > bss_lo)
                        memset((void *)bss_lo, 0, bss_hi - bss_lo);
                    if (map_prot != prot)
                        sys_mprotect((void *)seg_start, filesz_pg, prot);
                }
            }
        }

        if (memsz_pg > filesz_pg) {
            void *am = sys_mmap((void *)(seg_start + filesz_pg), memsz_pg - filesz_pg,
                                prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (vr_mmap_failed(am)) {
                vr_arena_release(ar);
                return -ENOMEM;
            }
        }
    }

    vr_arena_release(ar);
    out->entry      = load_bias + eh.e_entry;
    out->phdr_vaddr = pt_phdr_vaddr ? pt_phdr_vaddr : fallback_phdr;
    out->phent      = eh.e_phentsize;
    out->phnum      = eh.e_phnum;
    return 0;
}

static struct vr_exec_handoff g_handoff_tmp;
static struct elf_loaded      g_main_elf;
static struct elf_loaded      g_interp_elf;

void vr_complete_handoff_and_jump(uintptr_t raw_sp, int handoff_fd) {
    if (pread_exact(handoff_fd, &g_handoff_tmp, sizeof(g_handoff_tmp), 0) < 0 ||
        g_handoff_tmp.magic != VR_HANDOFF_MAGIC) {
        vr_dprintf(2, "vroot: corrupted execve handoff payload\n");
        sys_exit_group(127);
    }
    sys_close(handoff_fd);
    int elf_fd    = g_handoff_tmp.elf_fd;
    int interp_fd = g_handoff_tmp.interp_fd;

    /* Extract page size from kernel auxv and scrub __VROOT_HANDOFF_FD= from envp */
    uintptr_t *sp_words = (uintptr_t *)raw_sp;
    uintptr_t argc = sp_words[0];
    uintptr_t *envp = &sp_words[1 + argc + 1];

    size_t key_len = vr_strlen(VR_ENV_HANDOFF_KEY);
    int remove_idx = -1;
    int env_count = 0;
    for (; envp[env_count] != 0; env_count++) {
        char *e = (char *)envp[env_count];
        if (vr_strncmp(e, VR_ENV_HANDOFF_KEY, key_len) == 0) {
            memset(e, 0, vr_strlen(e));
            remove_idx = env_count;
        }
    }

    uintptr_t *auxv = &envp[env_count + 1];
    int aux_words = 0;
    size_t page_size = 4096;
    for (; auxv[aux_words] != AT_NULL; aux_words += 2) {
        if (auxv[aux_words] == AT_PAGESZ && auxv[aux_words + 1] != 0)
            page_size = (size_t)auxv[aux_words + 1];
    }
    aux_words += 2; /* include AT_NULL, 0 */

    if (remove_idx >= 0) {
        size_t tail_words = (size_t)(env_count - remove_idx) + (size_t)aux_words;
        memmove(&envp[remove_idx], &envp[remove_idx + 1], tail_words * sizeof(uintptr_t));
        auxv = &envp[env_count]; /* shifted left by 1 word */
    }

    /* Restore container config & process state */
    g_cfg = g_handoff_tmp.cfg;
    memset(&g_proc, 0, sizeof(g_proc));
    g_proc.init_pid  = sys_getpid();
    g_proc.page_size = page_size;
    g_proc.cred      = g_handoff_tmp.cred;
    vr_strlcpy(g_proc.host_exe, g_handoff_tmp.host_elf, sizeof(g_proc.host_exe));
    vr_strlcpy(g_proc.guest_exe, g_handoff_tmp.guest_exe, sizeof(g_proc.guest_exe));

    /* Arm dontfork sentinel & initialize per-process subsystems */
    vr_proc_arm_dontfork();
    vr_vfs_init();
    vr_netlink_init();
    if (vr_install_sigsys_handler() < 0) {
        vr_dprintf(2, "vroot: failed to install SIGSYS handler\n");
        sys_exit_group(127);
    }

    /* Map main guest ELF (and PT_INTERP if dynamically linked) directly from
     * pinned read-only FDs opened during validation, then close both before entry. */
    int rc = map_elf_fd(elf_fd, VR_PIE_MAIN_BASE, &g_main_elf);
    if (elf_fd >= 0)
        sys_close(elf_fd);
    if (rc < 0) {
        if (interp_fd >= 0)
            sys_close(interp_fd);
        vr_dprintf(2, "vroot: failed to map %s (%d)\n", g_proc.guest_exe, rc);
        sys_exit_group(127);
    }

    uintptr_t entry = g_main_elf.entry;
    uintptr_t at_base = 0;

    if (g_main_elf.has_interp) {
        if (interp_fd < 0 || map_elf_fd(interp_fd, VR_PIE_INTERP_BASE, &g_interp_elf) < 0) {
            if (interp_fd >= 0)
                sys_close(interp_fd);
            vr_dprintf(2, "vroot: failed to map interpreter %s\n", g_main_elf.interp);
            sys_exit_group(127);
        }
        sys_close(interp_fd);
        entry   = g_interp_elf.entry;
        at_base = g_interp_elf.load_base;
    } else if (interp_fd >= 0) {
        sys_close(interp_fd);
    }

    /* Patch auxv in place on stack */
    for (int i = 0; auxv[i] != AT_NULL; i += 2) {
        switch (auxv[i]) {
        case AT_PHDR:   auxv[i + 1] = g_main_elf.phdr_vaddr; break;
        case AT_PHENT:  auxv[i + 1] = g_main_elf.phent;      break;
        case AT_PHNUM:  auxv[i + 1] = g_main_elf.phnum;      break;
        case AT_ENTRY:  auxv[i + 1] = g_main_elf.entry;      break;
        case AT_BASE:   auxv[i + 1] = at_base;             break;
        case AT_EXECFN: auxv[i + 1] = (uintptr_t)g_proc.guest_exe; break;
        case AT_UID:    auxv[i + 1] = g_proc.cred.ruid;    break;
        case AT_EUID:   auxv[i + 1] = g_proc.cred.euid;    break;
        case AT_GID:    auxv[i + 1] = g_proc.cred.rgid;    break;
        case AT_EGID:   auxv[i + 1] = g_proc.cred.egid;    break;
        case AT_SECURE: auxv[i + 1] = 0;                   break;
        default: break;
        }
    }

    /* Set /proc/<pid>/comm to guest executable basename */
    const char *slash = vr_strrchr(g_proc.guest_exe, '/');
    const char *comm  = slash ? slash + 1 : g_proc.guest_exe;
    char comm16[16];
    vr_strlcpy(comm16, comm, sizeof(comm16));
    VR_SYS5(__NR_prctl, PR_SET_NAME, comm16, 0, 0, 0);

    vr_enter_guest(raw_sp, entry);
}
