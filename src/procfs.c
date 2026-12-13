/* src/procfs.c — Lightweight /proc virtualization & Android restricted-proc
 * fallback synthesis via anonymous memfd.
 *
 * Handles:
 *   - /proc/self/{exe,root,cwd} and /proc/<self_pid>/{exe,root,cwd} readlink
 *   - /proc/version, /proc/mounts, /proc/self/mounts, /proc/self/mountinfo
 *   - Fallback memfd synthesis when Android SELinux denies /proc/{loadavg,stat,
 *     uptime,vmstat} or /proc/sys/kernel/{cap_last_cap,overflowuid,overflowgid}
 *     (only when no explicit -b bind already covers that path).
 */
#include "vroot.h"

struct vr_sysinfo {
    int64_t  uptime;
    uint64_t loads[3];
    uint64_t totalram;
    uint64_t freeram;
    uint64_t sharedram;
    uint64_t bufferram;
    uint64_t totalswap;
    uint64_t freeswap;
    uint16_t procs;
    uint16_t pad;
    uint32_t pad2;
    uint64_t totalhigh;
    uint64_t freehigh;
    uint32_t mem_unit;
    char     _f[20 - 2 * sizeof(uint64_t) - sizeof(uint32_t)];
};

static bool has_explicit_bind(const char *guest_canon) {
    for (uint16_t i = 0; i < g_cfg.nbinds; i++) {
        if (vr_strcmp(g_cfg.binds[i].guest, guest_canon) == 0)
            return true;
    }
    return false;
}

static int make_memfd_text(const char *name, const char *content, size_t len) {
    long fd = VR_SYS2(__NR_memfd_create, name, MFD_CLOEXEC);
    if (fd < 0)
        return (int)fd;
    size_t off = 0;
    while (off < len) {
        ssize_t w = sys_write((int)fd, content + off, len - off);
        if (w <= 0)
            break;
        off += (size_t)w;
    }
    VR_SYS3(__NR_lseek, (int)fd, 0, 0 /* SEEK_SET */);
    return (int)fd;
}

int vr_proc_readlink(const char *guest_canon, char *buf, size_t bufsz) {
    if (!g_cfg.enable_proc)
        return 0;
    if (vr_strcmp(guest_canon, "/proc/mounts") == 0) {
        const char *t = "self/mounts";
        size_t n = vr_strlen(t);
        if (n > bufsz) n = bufsz;
        memcpy(buf, t, n);
        return (int)n;
    }

    char self_prefix[32];
    int sp_len = vr_snprintf(self_prefix, sizeof(self_prefix), "/proc/%d/", sys_getpid());
    const char *sub = NULL;
    if (vr_strncmp(guest_canon, "/proc/self/", 11) == 0)
        sub = guest_canon + 11;
    else if (vr_strncmp(guest_canon, self_prefix, (size_t)sp_len) == 0)
        sub = guest_canon + sp_len;

    if (!sub)
        return 0;

    const char *ans = NULL;
    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return -ENOMEM;
    char *cwd_guest = ar->buf[0];
    char *host_cwd  = ar->buf[1];

    if (vr_strcmp(sub, "exe") == 0) {
        ans = g_proc.guest_exe;
    } else if (vr_strcmp(sub, "root") == 0) {
        ans = "/";
    } else if (vr_strcmp(sub, "cwd") == 0) {
        if (VR_SYS2(__NR_getcwd, host_cwd, VR_PATH_MAX) >= 0) {
            vr_detranslate_path(host_cwd, cwd_guest);
            ans = cwd_guest;
        } else {
            ans = "/";
        }
    }

    if (!ans) {
        vr_arena_release(ar);
        return 0;
    }

    size_t len = vr_strlen(ans);
    if (len > bufsz)
        len = bufsz;
    memcpy(buf, ans, len);
    vr_arena_release(ar);
    return (int)len;
}

static int count_online_cpus(void) {
    uint64_t mask = 0;
    if (VR_SYS3(__NR_sched_getaffinity, 0, sizeof(mask), &mask) < 0 || mask == 0)
        return 4;
    int n = 0;
    for (int i = 0; i < 64; i++) {
        if (mask & (1ULL << i))
            n++;
    }
    return n > 0 ? n : 1;
}

enum vr_proc_node {
    VR_PROC_NONE = 0,
    VR_PROC_VERSION,
    VR_PROC_MOUNTS,
    VR_PROC_MOUNTINFO,
    VR_PROC_UPTIME,
    VR_PROC_LOADAVG,
    VR_PROC_STAT,
    VR_PROC_VMSTAT,
    VR_PROC_CAP_LAST_CAP,
    VR_PROC_OVERFLOW_ID,
    VR_PROC_INOTIFY_MAX_WATCHES,
};

static enum vr_proc_node classify_proc_node(const char *guest_canon) {
    if (!guest_canon || vr_strncmp(guest_canon, "/proc/", 6) != 0)
        return VR_PROC_NONE;
    if (vr_strcmp(guest_canon, "/proc/version") == 0)
        return VR_PROC_VERSION;
    if (vr_strcmp(guest_canon, "/proc/mounts") == 0 ||
        vr_strcmp(guest_canon, "/proc/self/mounts") == 0)
        return VR_PROC_MOUNTS;
    if (vr_strcmp(guest_canon, "/proc/self/mountinfo") == 0)
        return VR_PROC_MOUNTINFO;
    if (vr_strcmp(guest_canon, "/proc/uptime") == 0)
        return VR_PROC_UPTIME;
    if (vr_strcmp(guest_canon, "/proc/loadavg") == 0)
        return VR_PROC_LOADAVG;
    if (vr_strcmp(guest_canon, "/proc/stat") == 0)
        return VR_PROC_STAT;
    if (vr_strcmp(guest_canon, "/proc/vmstat") == 0)
        return VR_PROC_VMSTAT;
    if (vr_strcmp(guest_canon, "/proc/sys/kernel/cap_last_cap") == 0)
        return VR_PROC_CAP_LAST_CAP;
    if (vr_strcmp(guest_canon, "/proc/sys/kernel/overflowuid") == 0 ||
        vr_strcmp(guest_canon, "/proc/sys/kernel/overflowgid") == 0)
        return VR_PROC_OVERFLOW_ID;
    if (vr_strcmp(guest_canon, "/proc/sys/fs/inotify/max_user_watches") == 0)
        return VR_PROC_INOTIFY_MAX_WATCHES;

    char self_prefix[32];
    int sp_len = vr_snprintf(self_prefix, sizeof(self_prefix), "/proc/%d/", sys_getpid());
    if (sp_len > 0 && vr_strncmp(guest_canon, self_prefix, (size_t)sp_len) == 0) {
        const char *sub = guest_canon + sp_len;
        if (vr_strcmp(sub, "mounts") == 0)
            return VR_PROC_MOUNTS;
        if (vr_strcmp(sub, "mountinfo") == 0)
            return VR_PROC_MOUNTINFO;
    }
    return VR_PROC_NONE;
}

/* Returns 1 if intercepted (*out_fd set or negative errno), 0 if normal open should proceed */
int vr_proc_open_intercept(const char *guest_canon, int flags, int *out_fd) {
    if (!g_cfg.enable_proc || (flags & O_ACCMODE) != O_RDONLY)
        return 0;
    enum vr_proc_node node = classify_proc_node(guest_canon);
    if (node == VR_PROC_NONE || has_explicit_bind(guest_canon))
        return 0;

    if (node != VR_PROC_VERSION && node != VR_PROC_MOUNTS && node != VR_PROC_MOUNTINFO) {
        /* For Android-restricted host /proc files, try real host open first! */
        long real_fd = sys_openat(AT_FDCWD, guest_canon, flags, 0);
        if (real_fd >= 0) {
            *out_fd = (int)real_fd;
            return 1;
        }
        if (real_fd != -EACCES && real_fd != -ENOENT)
            return 0;
    }

    if (node == VR_PROC_CAP_LAST_CAP) {
        *out_fd = make_memfd_text("cap_last_cap", "40\n", 3);
        return 1;
    }
    if (node == VR_PROC_OVERFLOW_ID) {
        *out_fd = make_memfd_text("overflowid", "65534\n", 6);
        return 1;
    }
    if (node == VR_PROC_INOTIFY_MAX_WATCHES) {
        *out_fd = make_memfd_text("inotify_watches", "524288\n", 7);
        return 1;
    }

    struct vr_arena *ar = vr_arena_acquire();
    if (!ar)
        return 0;
    char *text = ar->buf[0];
    const size_t text_sz = VR_PATH_MAX;
    int n = 0;

    if (node == VR_PROC_VERSION) {
        n = vr_snprintf(text, text_sz,
                        "Linux version %s (vroot@android) (gcc (Debian 13) 14.2.0) #1 SMP PREEMPT\n",
                        g_cfg.uname_release);
        *out_fd = make_memfd_text("proc_version", text, (size_t)n);
        vr_arena_release(ar);
        return 1;
    }

    if (node == VR_PROC_MOUNTS) {
        n = vr_snprintf(text, text_sz,
                        "rootfs / ext4 rw,relatime 0 0\n"
                        "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
                        "tmpfs /dev tmpfs rw,nosuid 0 0\n"
                        "devpts /dev/pts devpts rw,nosuid,noexec,relatime 0 0\n"
                        "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
                        "sysfs /sys sysfs ro,nosuid,nodev,noexec,relatime 0 0\n"
                        "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n");
        *out_fd = make_memfd_text("proc_mounts", text, (size_t)n);
        vr_arena_release(ar);
        return 1;
    }

    if (node == VR_PROC_MOUNTINFO) {
        n = vr_snprintf(text, text_sz,
                        "20 1 0:2 / / rw,relatime - ext4 rootfs rw\n"
                        "21 20 0:3 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n"
                        "22 20 0:4 / /dev rw,nosuid - tmpfs tmpfs rw\n"
                        "23 22 0:5 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw\n"
                        "24 20 0:6 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro\n");
        *out_fd = make_memfd_text("proc_mountinfo", text, (size_t)n);
        vr_arena_release(ar);
        return 1;
    }

    struct vr_sysinfo si;
    memset(&si, 0, sizeof(si));
    VR_SYS1(__NR_sysinfo, &si);

    if (node == VR_PROC_UPTIME) {
        n = vr_snprintf(text, text_sz, "%ld.00 %ld.00\n",
                        (long)si.uptime, (long)si.uptime);
        *out_fd = make_memfd_text("proc_uptime", text, (size_t)n);
        vr_arena_release(ar);
        return 1;
    }

    if (node == VR_PROC_LOADAVG) {
        unsigned long l0 = si.loads[0] >> 16;
        unsigned long l1 = si.loads[1] >> 16;
        unsigned long l2 = si.loads[2] >> 16;
        n = vr_snprintf(text, text_sz, "%lu.00 %lu.00 %lu.00 1/%u %d\n",
                        l0, l1, l2, si.procs ? si.procs : 64u, sys_getpid());
        *out_fd = make_memfd_text("proc_loadavg", text, (size_t)n);
        vr_arena_release(ar);
        return 1;
    }

    if (node == VR_PROC_STAT) {
        int ncpus = count_online_cpus();
        uint64_t ticks = (uint64_t)(si.uptime > 0 ? si.uptime : 1) * 100ULL;
        int pos = vr_snprintf(text, text_sz,
                              "cpu  %lu 0 %lu %lu 0 0 0 0 0 0\n",
                              ticks / 10, ticks / 20, ticks * (uint64_t)ncpus);
        for (int c = 0; c < ncpus && pos < (int)text_sz - 128; c++) {
            pos += vr_snprintf(text + pos, text_sz - (size_t)pos,
                               "cpu%d %lu 0 %lu %lu 0 0 0 0 0 0\n",
                               c, ticks / 10, ticks / 20, ticks);
        }
        pos += vr_snprintf(text + pos, text_sz - (size_t)pos,
                           "ctxt 100000\nbtime 1700000000\nprocesses %u\nprocs_running 1\nprocs_blocked 0\n",
                           si.procs ? (unsigned)si.procs * 10u : 1000u);
        *out_fd = make_memfd_text("proc_stat", text, (size_t)pos);
        vr_arena_release(ar);
        return 1;
    }

    if (node == VR_PROC_VMSTAT) {
        uint64_t unit = si.mem_unit ? si.mem_unit : 1;
        uint64_t free_pg = (si.freeram * unit) / 4096ULL;
        n = vr_snprintf(text, text_sz,
                        "nr_free_pages %lu\npgpgin 0\npgpgout 0\npswpin 0\npswpout 0\npgfault 1000\n",
                        free_pg);
        *out_fd = make_memfd_text("proc_vmstat", text, (size_t)n);
        vr_arena_release(ar);
        return 1;
    }

    vr_arena_release(ar);
    return 0;
}

bool vr_proc_stat_intercept(const char *guest_canon, struct vr_stat *st) {
    if (!g_cfg.enable_proc || classify_proc_node(guest_canon) == VR_PROC_NONE || has_explicit_bind(guest_canon))
        return false;
    memset(st, 0, sizeof(*st));
    st->st_dev     = 4;
    st->st_ino     = vr_hash_bytes(guest_canon, vr_strlen(guest_canon)) | 1ULL;
    st->st_mode    = S_IFREG | 0444;
    st->st_nlink   = 1;
    st->st_blksize = 4096;
    return true;
}
