/* src/main.c — CLI parsing, capability probe, subreaper (--kill-on-exit),
 * and initial container bootstrap vs. execve handoff dispatch.
 */
#include "vroot.h"

struct vr_config     g_cfg;
struct vr_proc_state g_proc;

static void print_usage(void) {
    vr_dprintf(1,
        "Usage: vroot [options] -r <rootfs> [command [args...]]\n"
        "\n"
        "Options:\n"
        "  -r, --rootfs=<path>       Guest root filesystem path\n"
        "  -b, --bind=<src[:dst]>    Bind host path <src> at guest <dst>\n"
        "  -w, --cwd=<dir>           Initial working directory inside guest (default: /)\n"
        "  -0, --root                Fake root identity (uid=0, gid=0; fast stat mode)\n"
        "      --strict-id0          Also trap fstat(fd) to spoof uid/gid (for dpkg/apt)\n"
        "  -i, --change-id=<u:g>     Fake custom uid:gid\n"
        "  -l, --link2symlink        Emulate hardlinks via .l2s symlinks (proot-compatible)\n"
        "  -k, --kernel-release=<r>  Spoof uname kernel release (default: 6.12.0-vroot)\n"
        "  -E, --env=<KEY=VAL>       Set guest environment variable (clean env if used)\n"
        "      --clean-env           Start guest with clean environment\n"
        "      --no-proc             Disable built-in /proc passthrough & synthesis\n"
        "      --no-dev              Disable built-in /dev node passthrough\n"
        "      --kill-on-exit        Run lightweight subreaper to terminate children on exit\n"
        "      --probe               Probe host kernel & SELinux capabilities and exit\n"
        "  -v, --verbose             Enable diagnostic logging\n"
        "  -h, --help                Show this help\n");
}

/* Resolve canonical host path of an existing host directory/file at startup */
static int resolve_host_path(const char *in, char out[VR_PATH_MAX]) {
    long fd = sys_openat(AT_FDCWD, in, O_PATH | O_CLOEXEC, 0);
    if (fd < 0)
        return (int)fd;
    char fdlink[64];
    vr_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", (int)fd);
    ssize_t n = sys_readlinkat(AT_FDCWD, fdlink, out, VR_PATH_MAX - 1);
    sys_close((int)fd);
    if (n <= 0)
        return -ENOENT;
    out[n] = '\0';
    while (n > 1 && out[n - 1] == '/')
        out[--n] = '\0';
    return 0;
}

static int add_bind_spec(const char *spec) {
    if (g_cfg.nbinds >= VR_MAX_BINDS)
        return -ENOMEM;

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;

    char *src_raw    = ar->buf[0];
    char *dst_raw    = ar->buf[1];
    char *host_canon = ar->buf[2];
    char *guest_norm = ar->buf[3];
    bool ro = false;

    const char *colon = vr_strchr(spec, ':');
    if (!colon) {
        vr_strlcpy(src_raw, spec, VR_PATH_MAX);
        vr_strlcpy(dst_raw, spec, VR_PATH_MAX);
    } else {
        size_t slen = (size_t)(colon - spec);
        if (slen >= VR_PATH_MAX) {
            vr_arena_release(ar);
            return -ENAMETOOLONG;
        }
        memcpy(src_raw, spec, slen);
        src_raw[slen] = '\0';

        const char *colon2 = vr_strchr(colon + 1, ':');
        if (colon2 && vr_strcmp(colon2 + 1, "ro") == 0) {
            size_t dlen = (size_t)(colon2 - (colon + 1));
            if (dlen >= VR_PATH_MAX) {
                vr_arena_release(ar);
                return -ENAMETOOLONG;
            }
            memcpy(dst_raw, colon + 1, dlen);
            dst_raw[dlen] = '\0';
            ro = true;
        } else {
            vr_strlcpy(dst_raw, colon + 1, VR_PATH_MAX);
        }
    }

    if (resolve_host_path(src_raw, host_canon) < 0) {
        /* Skip non-existent optional host bind gracefully with warning if verbose */
        if (g_cfg.verbose)
            vr_dprintf(2, "vroot: skipping missing bind source %s\n", src_raw);
        vr_arena_release(ar);
        return 0;
    }

    if (dst_raw[0] != '/') {
        vr_snprintf(guest_norm, VR_PATH_MAX, "/%s", dst_raw);
    } else {
        vr_strlcpy(guest_norm, dst_raw, VR_PATH_MAX);
    }
    size_t glen = vr_strlen(guest_norm);
    while (glen > 1 && guest_norm[glen - 1] == '/')
        guest_norm[--glen] = '\0';

    if (vr_strlen(host_canon) >= VR_BIND_PATH_MAX || glen >= VR_BIND_PATH_MAX) {
        vr_arena_release(ar);
        return -ENAMETOOLONG;
    }

    struct vr_bind *b = &g_cfg.binds[g_cfg.nbinds++];
    vr_strlcpy(b->guest, guest_norm, sizeof(b->guest));
    vr_strlcpy(b->host, host_canon, sizeof(b->host));
    b->guest_len = (uint16_t)glen;
    b->host_len  = (uint16_t)vr_strlen(host_canon);
    b->readonly  = ro;
    vr_arena_release(ar);
    return 0;
}

static int run_probe(void) {
    struct vr_utsname uts;
    memset(&uts, 0, sizeof(uts));
    VR_SYS1(__NR_uname, &uts);
    vr_dprintf(1, "vroot capability probe:\n");
    vr_dprintf(1, "  kernel       : %s %s (%s)\n", uts.sysname, uts.release, uts.machine);
    vr_dprintf(1, "  image range  : %p .. %p\n", __vr_image_start, __vr_image_end);
    vr_dprintf(1, "  gate range   : %p .. %p\n", __vr_gate_start, __vr_gate_end);

    long mfd = VR_SYS2(__NR_memfd_create, "vr_probe", MFD_CLOEXEC);
    vr_dprintf(1, "  memfd_create : %s\n", mfd >= 0 ? "ok" : "DENIED");
    if (mfd >= 0)
        sys_close((int)mfd);

    void *ax = sys_mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    bool execmem_ok = false;
    if (!vr_mmap_failed(ax)) {
        execmem_ok = (sys_mprotect(ax, 4096, PROT_READ | PROT_EXEC) == 0);
        sys_munmap(ax, 4096);
    }
    vr_dprintf(1, "  anon execmem : %s\n", execmem_ok ? "ok" : "DENIED");

    return (mfd >= 0) ? 0 : 1;
}

static bool probe_file_prot_exec_dir(const char *dir_path, bool *blocked_out) {
    if (!dir_path || dir_path[0] == '\0')
        return false;
    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return false;
    char *p = ar->buf[0];
    const char *base = (dir_path[0] == '/' && dir_path[1] == '\0') ? "" : dir_path;
    vr_snprintf(p, VR_PATH_MAX, "%s/.vr_xprobe.%d", base, sys_getpid());
    long fd = sys_openat(AT_FDCWD, p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        vr_arena_release(ar);
        return false;
    }
    VR_SYS3(__NR_unlinkat, AT_FDCWD, p, 0);
    char zero = 0;
    sys_write((int)fd, &zero, 1);
    size_t pgsz = g_proc.page_size ? g_proc.page_size : 4096;
    void *m = sys_mmap(NULL, pgsz, PROT_READ | PROT_EXEC, MAP_PRIVATE, (int)fd, 0);
    sys_close((int)fd);
    vr_arena_release(ar);
    if (vr_mmap_failed(m)) {
        *blocked_out = ((long)m == -EACCES || (long)m == -EPERM);
        return true;
    }
    sys_munmap(m, pgsz);
    *blocked_out = false;
    return true;
}

static bool detect_anon_exec_fallback(void) {
    bool blocked = false;
    if (probe_file_prot_exec_dir(g_cfg.rootfs, &blocked))
        return blocked;
    struct vr_arena *ar = vr_arena_acquire();
    if (ar) {
        vr_snprintf(ar->buf[0], VR_PATH_MAX, "%s/tmp",
                    g_cfg.rootfs_len == 1 ? "" : g_cfg.rootfs);
        bool ok = probe_file_prot_exec_dir(ar->buf[0], &blocked);
        vr_arena_release(ar);
        if (ok)
            return blocked;
    }
    if (probe_file_prot_exec_dir(g_cfg.shm_host, &blocked))
        return blocked;
    return false;
}

static const char *find_env_val(char **envp, const char *prefix) {
    size_t plen = vr_strlen(prefix);
    for (int i = 0; envp[i]; i++) {
        if (vr_strncmp(envp[i], prefix, plen) == 0)
            return envp[i] + plen;
    }
    return NULL;
}

static bool has_env_key(char **vec, int n, const char *prefix) {
    size_t plen = vr_strlen(prefix);
    for (int i = 0; i < n; i++) {
        if (vr_strncmp(vec[i], prefix, plen) == 0)
            return true;
    }
    return false;
}

/* Strip outer Termux/Android Bionic LD_PRELOAD & LD_LIBRARY_PATH (e.g.
 * libtermux-exec-ld-preload.so) so guest glibc/musl ld.so never warns. */
static bool is_host_android_ld_env(const char *kv) {
    const char *val = NULL;
    if (vr_strncmp(kv, "LD_PRELOAD=", 11) == 0)
        val = kv + 11;
    else if (vr_strncmp(kv, "LD_LIBRARY_PATH=", 16) == 0)
        val = kv + 16;
    if (!val)
        return false;
    for (const char *s = val; *s; s++) {
        if (vr_strncmp(s, "/data/data/", 11) == 0 ||
            vr_strncmp(s, "/apex/", 6) == 0 ||
            vr_strncmp(s, "/system/", 8) == 0)
            return true;
    }
    return false;
}

static pid_t read_proc_ppid(int pid, char buf[512]) {
    char p[32];
    vr_snprintf(p, sizeof(p), "/proc/%d/stat", pid);
    long fd = sys_openat(AT_FDCWD, p, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    ssize_t n = sys_read((int)fd, buf, 511);
    sys_close((int)fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    const char *rp = vr_strrchr(buf, ')');
    if (!rp || !rp[1] || !rp[2])
        return -1;
    const char *s = rp + 2;
    while (*s && *s != ' ')
        s++;
    return (pid_t)vr_parse_long(s, 10, NULL);
}

static int kill_reparented_children(pid_t self_pid) {
    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return 0;
    char *dbuf = ar->buf[0];
    char *sbuf = ar->buf[1];
    long dfd = sys_openat(AT_FDCWD, "/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) {
        vr_arena_release(ar);
        return 0;
    }
    int killed = 0;
    for (;;) {
        long nread = VR_SYS3(__NR_getdents64, (int)dfd, dbuf, VR_PATH_MAX);
        if (nread <= 0)
            break;
        for (long off = 0; off < nread; ) {
            const struct vr_dirent64 *d = (const struct vr_dirent64 *)(dbuf + off);
            off += d->d_reclen;
            if (d->d_name[0] < '1' || d->d_name[0] > '9')
                continue;
            const char *end = NULL;
            int pid = (int)vr_parse_long(d->d_name, 10, &end);
            if (!end || *end != '\0' || pid <= 1 || pid == self_pid)
                continue;
            if (read_proc_ppid(pid, sbuf) == self_pid) {
                if (VR_SYS2(__NR_kill, pid, SIGKILL) == 0)
                    killed++;
            }
        }
    }
    sys_close((int)dfd);
    vr_arena_release(ar);
    return killed;
}

/* Subreaper parent for --kill-on-exit */
static int run_subreaper_supervisor(pid_t child_pid) {
    /* Ignore TTY interrupt/job-control signals in the outer supervisor so
     * pressing Ctrl+C / Ctrl+\ / Ctrl+Z during `debian-vr <cmd>` never kills
     * or stops the supervisor while the guest foreground process handles it. */
    struct vr_ksigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.handler = SIG_IGN;
    static const int k_tty_sigs[] = { SIGINT, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU };
    for (size_t i = 0; i < sizeof(k_tty_sigs) / sizeof(k_tty_sigs[0]); i++)
        VR_SYS4(__NR_rt_sigaction, k_tty_sigs[i], &sa_ign, NULL, sizeof(vr_sigset_t));

    int exit_code = 0;
    for (;;) {
        int status = 0;
        pid_t w = (pid_t)VR_SYS4(__NR_wait4, -1, &status, __WALL, NULL);
        if (w < 0) {
            if (w == -EINTR)
                continue;
            break;
        }
        if (w == child_pid) {
            if ((status & 0x7f) == 0)
                exit_code = (status >> 8) & 0xff;
            else
                exit_code = 128 + (status & 0x7f);
            break;
        }
    }

    pid_t self_pid = sys_getpid();
    for (int pass = 0; pass < 16; pass++) {
        int killed = kill_reparented_children(self_pid);
        for (int i = 0; i < killed; i++) {
            long w = VR_SYS4(__NR_wait4, -1, NULL, __WALL, NULL);
            if (w < 0 && w != -EINTR)
                break;
        }
        while (VR_SYS4(__NR_wait4, -1, NULL, WNOHANG | __WALL, NULL) > 0)
            ;
        if (killed == 0)
            break;
    }
    return exit_code;
}

int vr_main(uintptr_t *raw_sp) {
    int argc = (int)raw_sp[0];
    char **argv = (char **)&raw_sp[1];
    char **envp = &argv[argc + 1];

    /* Fast path: are we resuming right after a real kernel execve handoff? */
    const char *hd_str = find_env_val(envp, VR_ENV_HANDOFF_KEY);
    if (hd_str) {
        int hd_fd = (int)vr_parse_long(hd_str, 10, NULL);
        vr_complete_handoff_and_jump((uintptr_t)raw_sp, hd_fd);
    }

    /* Initial CLI invocation */
    memset(&g_cfg, 0, sizeof(g_cfg));
    memset(&g_proc, 0, sizeof(g_proc));

    g_cfg.host_uid       = sys_getuid_real();
    g_cfg.host_gid       = sys_getgid_real();
    g_cfg.enable_proc    = true;
    g_cfg.enable_dev     = true;
    g_cfg.force_fake_netlink = (find_env_val(envp, "VROOT_FORCE_FAKE_NETLINK=1") != NULL);
    g_cfg.force_l2s          = (find_env_val(envp, "VROOT_FORCE_L2S=1") != NULL);
    g_cfg.anon_exec_fallback = (find_env_val(envp, "VROOT_FORCE_ANON_EXEC=1") != NULL);
    vr_strlcpy(g_cfg.uname_release, "6.12.0-vroot", sizeof(g_cfg.uname_release));

    if (resolve_host_path("/proc/self/exe", g_cfg.self_exe) < 0) {
        vr_dprintf(2, "vroot: cannot resolve /proc/self/exe\n");
        return 1;
    }

    const char *rootfs_arg = NULL;
    const char *cwd_arg    = "/";
    uid_t fake_uid = g_cfg.host_uid;
    gid_t fake_gid = g_cfg.host_gid;
    bool kill_on_exit = false;
    bool clean_env = false;
    static char *custom_env[256];
    static char *clean_env_vec[260];
    int n_custom_env = 0;

    int argi = 1;
    while (argi < argc) {
        const char *a = argv[argi];
        if (vr_strcmp(a, "--") == 0) {
            argi++;
            break;
        }
        if (a[0] != '-' || a[1] == '\0')
            break;

        if (vr_strcmp(a, "-h") == 0 || vr_strcmp(a, "--help") == 0) {
            print_usage();
            return 0;
        } else if (vr_strcmp(a, "--probe") == 0) {
            return run_probe();
        } else if (vr_strcmp(a, "-0") == 0 || vr_strcmp(a, "--root") == 0) {
            g_cfg.id_mode = VR_ID_FAST;
            fake_uid = 0;
            fake_gid = 0;
        } else if (vr_strcmp(a, "--strict-id0") == 0) {
            g_cfg.id_mode = VR_ID_STRICT;
            fake_uid = 0;
            fake_gid = 0;
        } else if (vr_strcmp(a, "-l") == 0 || vr_strcmp(a, "--link2symlink") == 0) {
            g_cfg.enable_l2s = true;
        } else if (vr_strcmp(a, "--kill-on-exit") == 0) {
            kill_on_exit = true;
        } else if (vr_strcmp(a, "--clean-env") == 0) {
            clean_env = true;
        } else if (vr_strcmp(a, "--no-proc") == 0) {
            g_cfg.enable_proc = false;
        } else if (vr_strcmp(a, "--no-dev") == 0) {
            g_cfg.enable_dev = false;
        } else if (vr_strcmp(a, "-v") == 0 || vr_strcmp(a, "--verbose") == 0) {
            g_cfg.verbose = true;
        } else if (vr_strcmp(a, "-L") == 0 || vr_strcmp(a, "--sysvipc") == 0 ||
                   vr_strcmp(a, "--no-rewrite") == 0) {
            /* Accepted as compatibility no-op flags */
        } else if (vr_strcmp(a, "-r") == 0 || vr_strcmp(a, "--rootfs") == 0) {
            if (++argi >= argc) { vr_dprintf(2, "vroot: missing -r path\n"); return 1; }
            rootfs_arg = argv[argi];
        } else if (vr_strncmp(a, "--rootfs=", 9) == 0) {
            rootfs_arg = a + 9;
        } else if (vr_strcmp(a, "-w") == 0 || vr_strcmp(a, "--cwd") == 0 || vr_strcmp(a, "--pwd") == 0) {
            if (++argi >= argc) { vr_dprintf(2, "vroot: missing -w dir\n"); return 1; }
            cwd_arg = argv[argi];
        } else if (vr_strncmp(a, "--cwd=", 6) == 0 || vr_strncmp(a, "--pwd=", 6) == 0) {
            cwd_arg = a + 6;
        } else if (vr_strcmp(a, "-b") == 0 || vr_strcmp(a, "--bind") == 0 || vr_strcmp(a, "-m") == 0) {
            if (++argi >= argc) { vr_dprintf(2, "vroot: missing -b spec\n"); return 1; }
            if (add_bind_spec(argv[argi]) < 0) return 1;
        } else if (vr_strncmp(a, "--bind=", 7) == 0) {
            if (add_bind_spec(a + 7) < 0) return 1;
        } else if (vr_strcmp(a, "-k") == 0 || vr_strcmp(a, "--kernel-release") == 0) {
            if (++argi >= argc) return 1;
            vr_strlcpy(g_cfg.uname_release, argv[argi], sizeof(g_cfg.uname_release));
        } else if (vr_strncmp(a, "--kernel-release=", 17) == 0) {
            vr_strlcpy(g_cfg.uname_release, a + 17, sizeof(g_cfg.uname_release));
        } else if (vr_strcmp(a, "-i") == 0 || vr_strcmp(a, "--change-id") == 0) {
            if (++argi >= argc) return 1;
            const char *end = NULL;
            fake_uid = (uid_t)vr_parse_long(argv[argi], 10, &end);
            fake_gid = (end && *end == ':') ? (gid_t)vr_parse_long(end + 1, 10, NULL) : fake_uid;
            if (g_cfg.id_mode == VR_ID_NONE)
                g_cfg.id_mode = VR_ID_FAST;
        } else if (vr_strncmp(a, "--change-id=", 12) == 0) {
            const char *end = NULL;
            fake_uid = (uid_t)vr_parse_long(a + 12, 10, &end);
            fake_gid = (end && *end == ':') ? (gid_t)vr_parse_long(end + 1, 10, NULL) : fake_uid;
            if (g_cfg.id_mode == VR_ID_NONE)
                g_cfg.id_mode = VR_ID_FAST;
        } else if (vr_strcmp(a, "-E") == 0 || vr_strcmp(a, "--env") == 0) {
            if (++argi >= argc) return 1;
            clean_env = true;
            if (n_custom_env < 254)
                custom_env[n_custom_env++] = argv[argi];
        } else if (vr_strncmp(a, "--env=", 6) == 0) {
            clean_env = true;
            if (n_custom_env < 254)
                custom_env[n_custom_env++] = (char *)(a + 6);
        } else {
            vr_dprintf(2, "vroot: unknown option '%s'\n", a);
            return 1;
        }
        argi++;
    }

    if (!rootfs_arg) {
        vr_dprintf(2, "vroot: -r <rootfs> is required (try --help)\n");
        return 1;
    }

    if (resolve_host_path(rootfs_arg, g_cfg.rootfs) < 0) {
        vr_dprintf(2, "vroot: cannot access rootfs '%s'\n", rootfs_arg);
        return 1;
    }
    g_cfg.rootfs_len = (uint16_t)vr_strlen(g_cfg.rootfs);

    /* Configure .l2s directory (respect PROOT_L2S_DIR if set, else <rootfs>/.l2s) */
    if (g_cfg.enable_l2s) {
        const char *env_l2s = find_env_val(envp, "PROOT_L2S_DIR=");
        if (env_l2s && env_l2s[0]) {
            VR_SYS3(__NR_mkdirat, AT_FDCWD, env_l2s, 0755);
            if (resolve_host_path(env_l2s, g_cfg.l2s_dir) < 0)
                vr_strlcpy(g_cfg.l2s_dir, env_l2s, sizeof(g_cfg.l2s_dir));
        } else {
            vr_snprintf(g_cfg.l2s_dir, sizeof(g_cfg.l2s_dir), "%s/.l2s",
                        g_cfg.rootfs_len == 1 ? "" : g_cfg.rootfs);
            VR_SYS3(__NR_mkdirat, AT_FDCWD, g_cfg.l2s_dir, 0755);
        }
        g_cfg.l2s_len = (uint16_t)vr_strlen(g_cfg.l2s_dir);
    }

    /* Set up /dev/shm backing directory when host lacks /dev/shm (e.g. Android) */
    bool has_shm_bind = false;
    for (uint16_t i = 0; i < g_cfg.nbinds; i++) {
        if (vr_strcmp(g_cfg.binds[i].guest, "/dev/shm") == 0) {
            vr_strlcpy(g_cfg.shm_host, g_cfg.binds[i].host, sizeof(g_cfg.shm_host));
            has_shm_bind = true;
            break;
        }
    }
    if (!has_shm_bind) {
        struct vr_stat shm_st;
        if (sys_newfstatat(AT_FDCWD, "/dev/shm", &shm_st, 0) == 0 && S_ISDIR(shm_st.st_mode)) {
            vr_strlcpy(g_cfg.shm_host, "/dev/shm", sizeof(g_cfg.shm_host));
        } else {
            vr_snprintf(g_cfg.shm_host, sizeof(g_cfg.shm_host), "%s/tmp/.vroot-shm",
                        g_cfg.rootfs_len == 1 ? "" : g_cfg.rootfs);
            VR_SYS3(__NR_mkdirat, AT_FDCWD, g_cfg.shm_host, 01777);
        }
    }

    /* Sort binds longest-guest-path first so deeper mounts take precedence */
    {
        static struct vr_bind sort_tmp;
        for (uint16_t i = 1; i < g_cfg.nbinds; i++) {
            sort_tmp = g_cfg.binds[i];
            int j = (int)i - 1;
            while (j >= 0 && g_cfg.binds[j].guest_len < sort_tmp.guest_len) {
                g_cfg.binds[j + 1] = g_cfg.binds[j];
                j--;
            }
            g_cfg.binds[j + 1] = sort_tmp;
        }
    }

    /* Optional --kill-on-exit subreaper fork (zero ptrace, 0% CPU sleep) */
    if (kill_on_exit) {
        VR_SYS5(__NR_prctl, PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
        long pid = VR_SYS5(__NR_clone, SIGCHLD, 0, NULL, NULL, 0);
        if (pid < 0) {
            vr_dprintf(2, "vroot: fork failed\n");
            return 1;
        }
        if (pid > 0)
            return run_subreaper_supervisor((pid_t)pid);
    }

    /* Initialize child runtime state */
    size_t page_size = 4096;
    {
        int envc = 0;
        while (envp[envc])
            envc++;
        uintptr_t *auxv = (uintptr_t *)&envp[envc + 1];
        for (int i = 0; auxv[i] != AT_NULL; i += 2) {
            if (auxv[i] == AT_PAGESZ && auxv[i + 1] != 0)
                page_size = (size_t)auxv[i + 1];
        }
    }
    g_proc.init_pid  = sys_getpid();
    g_proc.page_size = page_size;
    vr_proc_arm_dontfork();
    g_proc.cred = (struct vr_cred){
        .ruid = fake_uid, .euid = fake_uid, .suid = fake_uid, .fsuid = fake_uid,
        .rgid = fake_gid, .egid = fake_gid, .sgid = fake_gid, .fsgid = fake_gid,
        .caps_effective = (fake_uid == 0) ? 0xffffffffU : 0U,
        .keep_caps = false,
    };

    vr_vfs_init();
    vr_netlink_init();

    /* Reset SIGPIPE to SIG_DFL (Termux/Android shells sometimes inherit SIG_IGN) */
    struct vr_ksigaction sa_dfl;
    memset(&sa_dfl, 0, sizeof(sa_dfl));
    VR_SYS4(__NR_rt_sigaction, SIGPIPE, &sa_dfl, NULL, sizeof(vr_sigset_t));

    /* Change real host cwd to translated initial guest cwd */
    {
        struct vr_arena *ar = vr_arena_acquire();
        if (!ar)
            return 1;
        char *host_cwd  = ar->buf[0];
        char *canon_cwd = ar->buf[1];
        if (vr_translate_path(AT_FDCWD, cwd_arg, VR_RES_FOLLOW, host_cwd, canon_cwd) < 0 ||
            VR_SYS1(__NR_chdir, host_cwd) < 0) {
            vr_dprintf(2, "vroot: invalid working directory '%s'\n", cwd_arg);
            vr_arena_release(ar);
            return 1;
        }
        vr_arena_release(ar);
    }

    /* Auto-enable anonymous PROT_EXEC fallback only if host blocks file-backed
     * mmap(PROT_EXEC) on the guest rootfs mount. */
    if (!g_cfg.anon_exec_fallback)
        g_cfg.anon_exec_fallback = detect_anon_exec_fallback();

    /* Install SIGSYS handler & single container-wide Seccomp-BPF filter */
    if (vr_install_sigsys_handler() < 0) {
        vr_dprintf(2, "vroot: failed to install SIGSYS handler\n");
        return 1;
    }
    if (vr_install_seccomp() < 0) {
        vr_dprintf(2, "vroot: failed to install seccomp-BPF filter\n");
        return 1;
    }

    /* Build guest argv & envp */
    char *default_argv[] = { "/bin/sh", NULL };
    char **guest_argv = (argi < argc) ? &argv[argi] : default_argv;

    static char *filtered_env_vec[2048];
    char term_buf[128], colorterm_buf[64];
    char **guest_envp = envp;
    if (clean_env) {
        int k = 0;
        for (int i = 0; i < n_custom_env; i++)
            clean_env_vec[k++] = custom_env[i];
        const char *term = find_env_val(envp, "TERM=");
        const char *cterm = find_env_val(envp, "COLORTERM=");
        if (term && !has_env_key(clean_env_vec, k, "TERM=")) {
            vr_snprintf(term_buf, sizeof(term_buf), "TERM=%s", term);
            clean_env_vec[k++] = term_buf;
        }
        if (cterm && !has_env_key(clean_env_vec, k, "COLORTERM=")) {
            vr_snprintf(colorterm_buf, sizeof(colorterm_buf), "COLORTERM=%s", cterm);
            clean_env_vec[k++] = colorterm_buf;
        }
        clean_env_vec[k] = NULL;
        guest_envp = clean_env_vec;
    } else if (g_cfg.rootfs_len > 1) {
        int k = 0;
        for (int i = 0; envp[i] && k < 2047; i++) {
            if (is_host_android_ld_env(envp[i]))
                continue;
            filtered_env_vec[k++] = envp[i];
        }
        filtered_env_vec[k] = NULL;
        guest_envp = filtered_env_vec;
    }

    int rc = vr_prepare_and_exec(AT_FDCWD, guest_argv[0], guest_argv, guest_envp, 0);
    vr_dprintf(2, "vroot: exec '%s' failed (errno %d)\n", guest_argv[0], -rc);
    return (rc == -ENOENT) ? 127 : 126;
}
