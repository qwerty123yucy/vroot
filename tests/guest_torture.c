/* tests/guest_torture.c — Comprehensive invariant, edge-case, concurrency,
 * SIMD/GPR-preservation, code-integrity, signal-reentrancy, and multithreaded
 * execve test suite executed INSIDE an unprivileged isolated vroot rootfs.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <setjmp.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <sys/syscall.h>

extern char **environ;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (errno=%d: %s)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, errno, strerror(errno)); \
        exit(1); \
    } \
} while (0)

static void read_text(const char *path, char *buf, size_t sz) {
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0, "open(%s)", path);
    ssize_t n = read(fd, buf, sz - 1);
    CHECK(n >= 0, "read(%s)", path);
    buf[n] = '\0';
    close(fd);
}

/* 1. VFS Containment, Symlinks, /proc, /dev/shm */
static void test_vfs_and_proc(void) {
    char buf[512];

    /* Verify we read GUEST /etc/vroot_marker and cannot escape via .. */
    read_text("/etc/vroot_marker", buf, sizeof(buf));
    CHECK(strcmp(buf, "GUEST_ROOT_OK\n") == 0, "unexpected marker: %s", buf);

    read_text("/../../../../../../etc/vroot_marker", buf, sizeof(buf));
    CHECK(strcmp(buf, "GUEST_ROOT_OK\n") == 0, ".. escaped rootfs!");

    /* Absolute symlink inside guest must resolve inside guest rootfs */
    unlink("/tmp/abs_sym");
    CHECK(symlink("/etc/vroot_marker", "/tmp/abs_sym") == 0, "symlink abs");
    read_text("/tmp/abs_sym", buf, sizeof(buf));
    CHECK(strcmp(buf, "GUEST_ROOT_OK\n") == 0, "abs symlink escaped!");

    /* Relative multi-hop symlink */
    mkdir("/tmp/sub1", 0755);
    mkdir("/tmp/sub1/sub2", 0755);
    unlink("/tmp/sub1/sub2/rel_sym");
    CHECK(symlink("../../../etc/vroot_marker", "/tmp/sub1/sub2/rel_sym") == 0, "symlink rel");
    read_text("/tmp/sub1/sub2/rel_sym", buf, sizeof(buf));
    CHECK(strcmp(buf, "GUEST_ROOT_OK\n") == 0, "rel symlink failed");

    /* Symlink loop -> ELOOP */
    unlink("/tmp/loop_a");
    unlink("/tmp/loop_b");
    CHECK(symlink("/tmp/loop_b", "/tmp/loop_a") == 0, "loop_a");
    CHECK(symlink("/tmp/loop_a", "/tmp/loop_b") == 0, "loop_b");
    errno = 0;
    CHECK(open("/tmp/loop_a", O_RDONLY) == -1 && errno == ELOOP, "expected ELOOP");

    /* Dangling symlink O_CREAT vs O_CREAT|O_EXCL */
    unlink("/tmp/dang_link");
    unlink("/tmp/dang_target");
    CHECK(symlink("/tmp/dang_target", "/tmp/dang_link") == 0, "dang_link");
    errno = 0;
    CHECK(open("/tmp/dang_link", O_WRONLY | O_CREAT | O_EXCL, 0644) == -1 && errno == EEXIST,
          "O_CREAT|O_EXCL on dangling symlink must return EEXIST");
    int dfd = open("/tmp/dang_link", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(dfd >= 0, "O_CREAT through dangling symlink failed");
    CHECK(write(dfd, "ok", 2) == 2, "write dang");
    close(dfd);
    struct stat dst;
    CHECK(lstat("/tmp/dang_target", &dst) == 0 && S_ISREG(dst.st_mode), "dang_target not created");

    /* Trailing slash on regular file -> ENOTDIR */
    errno = 0;
    CHECK(open("/etc/vroot_marker/", O_RDONLY) == -1 && errno == ENOTDIR, "expected ENOTDIR");

    /* /proc/self/{exe,root,cwd,fd} & synthesized /proc files */
    ssize_t rl = readlink("/proc/self/root", buf, sizeof(buf) - 1);
    CHECK(rl == 1 && buf[0] == '/', "/proc/self/root=%.*s", (int)rl, buf);

    rl = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    CHECK(rl > 0, "/proc/self/exe readlink failed");
    buf[rl] = '\0';
    CHECK( strcmp(buf, "/test/guest_torture") == 0, "unexpected /proc/self/exe: %s", buf);

    CHECK(chdir("/tmp/sub1") == 0, "chdir");
    CHECK(getcwd(buf, sizeof(buf)) != NULL && strcmp(buf, "/tmp/sub1") == 0, "getcwd=%s", buf);
    rl = readlink("/proc/self/cwd", buf, sizeof(buf) - 1);
    CHECK(rl > 0, "readlink cwd");
    buf[rl] = '\0';
    CHECK(strcmp(buf, "/tmp/sub1") == 0, "/proc/self/cwd=%s", buf);
    CHECK(chdir("/") == 0, "chdir /");

    read_text("/proc/version", buf, sizeof(buf));
    CHECK(strstr(buf, "vroot") != NULL, "/proc/version=%s", buf);
    read_text("/proc/self/mounts", buf, sizeof(buf));
    CHECK(strstr(buf, "rootfs / ") != NULL, "/proc/self/mounts=%s", buf);
    struct stat pminfo_st;
    CHECK(stat("/proc/self/mountinfo", &pminfo_st) == 0 && S_ISREG(pminfo_st.st_mode),
          "stat(/proc/self/mountinfo) failed");
    read_text("/proc/self/mountinfo", buf, sizeof(buf));
    CHECK(strstr(buf, " / / ") != NULL, "/proc/self/mountinfo=%s", buf);

    /* dirfd + plain_leaf fstatat under /dev MUST resolve virtualized /dev nodes */
    int dev_dfd = open("/dev", O_RDONLY | O_DIRECTORY);
    CHECK(dev_dfd >= 0, "open(/dev, O_DIRECTORY)");
    struct stat dev_direct_st, dev_rel_st;
    CHECK(lstat("/dev/null", &dev_direct_st) == 0 && S_ISCHR(dev_direct_st.st_mode), "lstat(/dev/null)");
    CHECK(fstatat(dev_dfd, "null", &dev_rel_st, AT_SYMLINK_NOFOLLOW) == 0 &&
          S_ISCHR(dev_rel_st.st_mode) && dev_rel_st.st_rdev == dev_direct_st.st_rdev,
          "fstatat(/dev, \"null\", NOFOLLOW) bypassed /dev virtualization: mode=0%o", dev_rel_st.st_mode);
    CHECK(fstatat(dev_dfd, "urandom", &dev_rel_st, AT_SYMLINK_NOFOLLOW) == 0 &&
          S_ISCHR(dev_rel_st.st_mode), "fstatat(/dev, \"urandom\", NOFOLLOW) failed");
    close(dev_dfd);

    /* /dev/shm statfs TMPFS_MAGIC */
    struct statfs sfs;
    CHECK(statfs("/dev/shm", &sfs) == 0 && sfs.f_type == 0x01021994L,
          "/dev/shm f_type=0x%lx", (unsigned long)sfs.f_type);

    /* Read-only bind (:ro on /usr) must reject mutations with EROFS */
    errno = 0;
    CHECK(open("/usr/.vroot_ro_probe", O_WRONLY | O_CREAT, 0644) == -1 && errno == EROFS,
          "expected EROFS on :ro open(O_CREAT)");
    errno = 0;
    CHECK(mkdir("/usr/.vroot_ro_dir", 0755) == -1 && errno == EROFS,
          "expected EROFS on :ro mkdir");
    errno = 0;
    CHECK(unlink("/usr/bin") == -1 && errno == EROFS,
          "expected EROFS on :ro unlink");
    errno = 0;
    CHECK(chmod("/usr", 0755) == -1 && errno == EROFS,
          "expected EROFS on :ro chmod");
    errno = 0;
    CHECK(access("/usr", W_OK) == -1 && (errno == EROFS || errno == EACCES),
          "expected EROFS/EACCES on :ro access(W_OK)");

    /* openat2: resolve==0 works; non-zero RESOLVE_* must return ENOSYS (never silently ignored) */
    struct { uint64_t flags; uint64_t mode; uint64_t resolve; } how = { O_RDONLY, 0, 0 };
    int o2fd = (int)syscall(SYS_openat2, AT_FDCWD, "/etc/vroot_marker", &how, sizeof(how));
    CHECK(o2fd >= 0, "openat2(resolve=0) failed");
    close(o2fd);
    how.resolve = 0x08; /* RESOLVE_BENEATH */
    errno = 0;
    CHECK(syscall(SYS_openat2, AT_FDCWD, "/etc/vroot_marker", &how, sizeof(how)) == -1 &&
          errno == ENOSYS, "openat2(RESOLVE_BENEATH) must return ENOSYS");
    how.resolve = 0x04; /* RESOLVE_NO_SYMLINKS */
    errno = 0;
    CHECK(syscall(SYS_openat2, AT_FDCWD, "/etc/vroot_marker", &how, sizeof(how)) == -1 &&
          errno == ENOSYS, "openat2(RESOLVE_NO_SYMLINKS) must return ENOSYS");

    /* utimensat with a path is translated; futimens (NULL path) runs untrapped on the fd */
    int ufd = open("/tmp/utime_probe", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(ufd >= 0, "create utime_probe");
    struct timespec uts[2] = { { 1000000, 0 }, { 2000000, 0 } };
    CHECK(utimensat(AT_FDCWD, "/tmp/utime_probe", uts, 0) == 0, "utimensat(path)");
    struct stat ust;
    CHECK(stat("/tmp/utime_probe", &ust) == 0 && ust.st_mtime == 2000000,
          "mtime after utimensat(path)=%ld", (long)ust.st_mtime);
    uts[1].tv_sec = 3000000;
    CHECK(futimens(ufd, uts) == 0, "futimens");
    CHECK(fstat(ufd, &ust) == 0 && ust.st_mtime == 3000000,
          "mtime after futimens=%ld", (long)ust.st_mtime);
    close(ufd);
    unlink("/tmp/utime_probe");

    printf("  [PASS] Suite 1: VFS containment, :ro binds, openat2, symlinks, /proc & /dev/shm\n");
}

/* 2. .l2s Hardlink Emulation + Relocated proot-distro .l2s Compatibility */
static void test_l2s_hardlinks(void) {
    unlink("/tmp/hl_a");
    unlink("/tmp/hl_b");
    unlink("/tmp/hl_c");

    int fd = open("/tmp/hl_a", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0, "create hl_a");
    CHECK(write(fd, "hardlink-v1", 11) == 11, "write hl_a");
    close(fd);

    CHECK(link("/tmp/hl_a", "/tmp/hl_b") == 0, "link a->b");
    CHECK(link("/tmp/hl_b", "/tmp/hl_c") == 0, "link b->c");

    struct stat sa, sb, sc;
    CHECK(lstat("/tmp/hl_a", &sa) == 0, "lstat a");
    CHECK(lstat("/tmp/hl_b", &sb) == 0, "lstat b");
    CHECK(lstat("/tmp/hl_c", &sc) == 0, "lstat c");
    CHECK(S_ISREG(sa.st_mode) && S_ISREG(sb.st_mode) && S_ISREG(sc.st_mode),
          ".l2s reported as symlink instead of regular file!");
    CHECK(sa.st_ino == sb.st_ino && sb.st_ino == sc.st_ino, "ino mismatch");
    CHECK(sa.st_nlink == 3 && sb.st_nlink == 3 && sc.st_nlink == 3,
          "expected st_nlink=3, got %lu", (unsigned long)sa.st_nlink);

    /* POSIX same-inode rename(hl_b, hl_c) MUST be a no-op keeping both links and st_nlink=3 */
    CHECK(rename("/tmp/hl_b", "/tmp/hl_c") == 0, "same-inode .l2s rename failed");
    CHECK(lstat("/tmp/hl_b", &sb) == 0 && lstat("/tmp/hl_c", &sc) == 0 &&
          sb.st_nlink == 3 && sc.st_nlink == 3,
          "same-inode .l2s rename mutated links or nlink=%lu", (unsigned long)sc.st_nlink);

    /* Follow-mode stat via the slow resolver ("/./" defeats the clean-path fast path),
     * directly and through a symlink whose target is an emulated hardlink */
    struct stat sf;
    CHECK(stat("/tmp/./hl_c", &sf) == 0 && S_ISREG(sf.st_mode) && sf.st_nlink == 3 &&
          sf.st_ino == sa.st_ino, "stat through .l2s: mode=0%o nlink=%lu",
          sf.st_mode, (unsigned long)sf.st_nlink);
    unlink("/tmp/hl_sym");
    CHECK(symlink("/tmp/hl_c", "/tmp/hl_sym") == 0, "symlink to hardlink");
    CHECK(stat("/tmp/./hl_sym", &sf) == 0 && S_ISREG(sf.st_mode) && sf.st_nlink == 3,
          "stat symlink->.l2s: mode=0%o nlink=%lu", sf.st_mode, (unsigned long)sf.st_nlink);
    CHECK(lstat("/tmp/./hl_sym", &sf) == 0 && S_ISLNK(sf.st_mode), "lstat symlink->.l2s");
    char hbuf[32];
    read_text("/tmp/./hl_sym", hbuf, sizeof(hbuf));
    CHECK(strcmp(hbuf, "hardlink-v1") == 0, "read through symlink->.l2s: %s", hbuf);
    CHECK(unlink("/tmp/hl_sym") == 0, "unlink hl_sym");

    /* readlink on emulated hardlink must return EINVAL */
    char lbuf[128];
    errno = 0;
    CHECK(readlink("/tmp/hl_a", lbuf, sizeof(lbuf)) == -1 && errno == EINVAL,
          "readlink on hardlink must return EINVAL");

    /* O_RDONLY | O_NOFOLLOW (dpkg/apt safe_open pattern) must succeed! */
    int nf = open("/tmp/hl_b", O_RDONLY | O_NOFOLLOW);
    CHECK(nf >= 0, "O_NOFOLLOW open on .l2s hardlink failed!");
    char rbuf[32] = {0};
    CHECK(read(nf, rbuf, sizeof(rbuf)) == 11 && strcmp(rbuf, "hardlink-v1") == 0, "read nf");
    close(nf);

    /* Unlink one -> st_nlink drops to 2 */
    CHECK(unlink("/tmp/hl_a") == 0, "unlink a");
    CHECK(lstat("/tmp/hl_b", &sb) == 0 && sb.st_nlink == 2, "expected nlink=2, got %lu", (unsigned long)sb.st_nlink);

    /* Rename overwrite onto hl_b -> st_nlink on hl_c drops to 1 */
    int tf = open("/tmp/hl_other", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(tf >= 0, "hl_other");
    close(tf);
    CHECK(rename("/tmp/hl_other", "/tmp/hl_b") == 0, "rename onto hl_b");
    CHECK(lstat("/tmp/hl_c", &sc) == 0 && sc.st_nlink == 1, "expected nlink=1, got %lu", (unsigned long)sc.st_nlink);
    CHECK(unlink("/tmp/hl_c") == 0, "unlink c");
    CHECK(unlink("/tmp/hl_b") == 0, "unlink replaced b");

    /* Verify pre-seeded relocated proot-distro .l2s file (/test/relocated_proot_hl) */
    struct stat sr;
    CHECK(lstat("/test/relocated_proot_hl", &sr) == 0 && S_ISREG(sr.st_mode) && sr.st_nlink == 3,
          "relocated proot .l2s failed: mode=0%o nlink=%lu", sr.st_mode, (unsigned long)sr.st_nlink);
    read_text("/test/relocated_proot_hl", rbuf, sizeof(rbuf));
    CHECK(strcmp(rbuf, "PROOT_L2S_OK\n") == 0, "relocated content=%s", rbuf);

    printf("  [PASS] Suite 2: .l2s hardlinks, O_NOFOLLOW & proot-distro compatibility\n");
}

/* 3. Fake-Root Credentials, DAC_OVERRIDE, fork vs vfork MADV_DONTFORK Isolation */
static void test_creds_and_vfork(void) {
    CHECK(getuid() == 0 && geteuid() == 0 && getgid() == 0 && getegid() == 0, "not root");

    errno = 0;
    CHECK(chown("/tmp/definitely_missing_xyz", 0, 0) == -1 && errno == ENOENT,
          "chown missing must return ENOENT");

    int fd = open("/tmp/chown_test", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0, "chown_test");
    close(fd);
    CHECK(chown("/tmp/chown_test", 105, 65534) == 0, "fake-root chown failed");
    unlink("/tmp/chown_test");

    /* DAC_OVERRIDE on 0400 file inside 0500 directory (Go module cache pattern) */
    mkdir("/tmp/ro_dir", 0700);
    fd = open("/tmp/ro_dir/ro_file", O_WRONLY | O_CREAT | O_TRUNC, 0400);
    CHECK(fd >= 0, "create ro_file");
    close(fd);
    CHECK(chmod("/tmp/ro_dir", 0500) == 0, "chmod 0500");

    fd = open("/tmp/ro_dir/ro_file", O_RDWR);
    CHECK(fd >= 0, "DAC_OVERRIDE open O_RDWR failed");
    CHECK(write(fd, "x", 1) == 1, "write ro_file");
    close(fd);
    CHECK(unlink("/tmp/ro_dir/ro_file") == 0, "DAC_OVERRIDE unlink failed");
    CHECK(rmdir("/tmp/ro_dir") == 0, "rmdir ro_dir");

    /* vfork() child mutating uid MUST NOT corrupt parent's uid=0! */
    pid_t vpid = vfork();
    CHECK(vpid >= 0, "vfork");
    if (vpid == 0) {
        syscall(SYS_setuid, 1337);
        _exit(syscall(SYS_getuid) == 1337 ? 0 : 2);
    }
    int vst = 0;
    CHECK(waitpid(vpid, &vst, 0) == vpid && WIFEXITED(vst) && WEXITSTATUS(vst) == 0,
          "vfork child failed");
    CHECK(getuid() == 0 && geteuid() == 0,
          "vfork child clobbered parent credentials! uid=%u", getuid());

    /* fork() child permanent privilege drop (even after mmap(NULL, ...) + grandchild fork) */
    pid_t fpid = fork();
    CHECK(fpid >= 0, "fork");
    if (fpid == 0) {
        void *mp = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mp == MAP_FAILED) _exit(10);
        if (setresuid(1000, 1000, 1000) != 0) _exit(1);
        if (getuid() != 1000 || geteuid() != 1000) _exit(2);
        errno = 0;
        if (setuid(0) != -1 || errno != EPERM) _exit(3);
        pid_t gpid = fork();
        if (gpid < 0) _exit(4);
        if (gpid == 0)
            _exit((getuid() == 1000 && geteuid() == 1000) ? 0 : 5);
        int gst = 0;
        if (waitpid(gpid, &gst, 0) != gpid || !WIFEXITED(gst) || WEXITSTATUS(gst) != 0)
            _exit(6);
        munmap(mp, 4096);
        _exit(0);
    }
    CHECK(waitpid(fpid, &vst, 0) == fpid && WIFEXITED(vst) && WEXITSTATUS(vst) == 0,
          "fork privdrop status=%d", WEXITSTATUS(vst));
    CHECK(getuid() == 0, "fork affected parent uid");

    printf("  [PASS] Suite 3: Fake-root, DAC_OVERRIDE & fork/vfork credential isolation\n");
}

/* 4. Long AF_UNIX Socket (>108 byte host path) + SO_PEERCRED */
static void test_long_unix_socket(void) {
    /* Guest path is 96 bytes (< 108 sun_path max), while host path with
     * /tmp/vr_test_rootfs prefix is 115 bytes (> 108 sun_path max)! */
    const char *d1 = "/tmp/long_unix_dir_111111111111111111111111111111111111";
    const char *d2 = "/tmp/long_unix_dir_111111111111111111111111111111111111/"
                     "sub_22222222222222222222222222222222";
    const char *spath = "/tmp/long_unix_dir_111111111111111111111111111111111111/"
                        "sub_22222222222222222222222222222222/s.sock";
    mkdir(d1, 0755);
    mkdir(d2, 0755);
    unlink(spath);

    /* Relative bind after chdir + >16 iterations to verify closed-FD slot reclamation */
    for (int iter = 0; iter < 20; iter++) {
        char rel_name[32], full_expect[128];
        snprintf(rel_name, sizeof(rel_name), "r%02d.sock", iter);
        snprintf(full_expect, sizeof(full_expect), "%s/%s", d2, rel_name);
        unlink(full_expect);
        CHECK(chdir(d2) == 0, "chdir(d2)");
        int rs = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(rs >= 0, "rel socket");
        struct sockaddr_un rsa = { .sun_family = AF_UNIX };
        strncpy(rsa.sun_path, rel_name, sizeof(rsa.sun_path) - 1);
        CHECK(bind(rs, (struct sockaddr *)&rsa, sizeof(rsa)) == 0, "rel long AF_UNIX bind");
        CHECK(chdir("/") == 0, "chdir /");
        CHECK(listen(rs, 1) == 0, "rel listen");
        int rc = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un csa = { .sun_family = AF_UNIX };
        int csa_n = snprintf(csa.sun_path, sizeof(csa.sun_path), "%s", full_expect);
        CHECK(csa_n > 0 && (size_t)csa_n < sizeof(csa.sun_path), "full_expect too long");
        CHECK(connect(rc, (struct sockaddr *)&csa, sizeof(csa)) == 0, "rel connect");
        int ra = accept(rs, NULL, NULL);
        CHECK(ra >= 0, "rel accept");
        struct sockaddr_un got = {0};
        socklen_t got_len = sizeof(got);
        CHECK(getsockname(ra, (struct sockaddr *)&got, &got_len) == 0 &&
              strcmp(got.sun_path, full_expect) == 0,
              "rel getsockname iter=%d got=%s", iter, got.sun_path);
        close(ra);
        close(rc);
        close(rs);
        unlink(full_expect);
    }

    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(srv >= 0, "socket");
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    strncpy(sa.sun_path, spath, sizeof(sa.sun_path) - 1);
    CHECK(bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0, "long AF_UNIX bind failed");
    CHECK(listen(srv, 4) == 0, "listen");

    int cli = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(cli >= 0, "cli socket");
    CHECK(connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0, "long AF_UNIX connect failed");

    struct sockaddr_un peer_sa;
    socklen_t peer_len = sizeof(peer_sa);
    int acc = accept(srv, (struct sockaddr *)&peer_sa, &peer_len);
    CHECK(acc >= 0, "accept");

    struct sockaddr_un bound_sa;
    socklen_t bound_len = sizeof(bound_sa);
    CHECK(getsockname(acc, (struct sockaddr *)&bound_sa, &bound_len) == 0, "getsockname");
    CHECK(strcmp(bound_sa.sun_path, spath) == 0,
          "getsockname leaked host prefix: %s", bound_sa.sun_path);

    /* Short-buffer regression: detranslation must NEVER overwrite past caller capacity */
    struct {
        unsigned char buf[16];
        unsigned char canary[16];
    } short_box;
    memset(short_box.buf, 0, sizeof(short_box.buf));
    memset(short_box.canary, 0x5A, sizeof(short_box.canary));
    socklen_t short_len = sizeof(short_box.buf);
    CHECK(getsockname(acc, (struct sockaddr *)short_box.buf, &short_len) == 0,
          "short getsockname failed");
    CHECK(short_len == (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(spath) + 1),
          "short getsockname full length mismatch: got %u", short_len);
    for (size_t i = 0; i < sizeof(short_box.canary); i++)
        CHECK(short_box.canary[i] == 0x5A, "short getsockname overflowed caller buffer at +%zu!", i);
    CHECK(memcmp(short_box.buf + offsetof(struct sockaddr_un, sun_path), spath,
                 sizeof(short_box.buf) - offsetof(struct sockaddr_un, sun_path)) == 0,
          "short getsockname truncated prefix mismatch");

    struct ucred cred;
    socklen_t clen = sizeof(cred);
    CHECK(getsockopt(acc, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0, "SO_PEERCRED");
    CHECK(cred.uid == 0 && cred.gid == 0, "SO_PEERCRED uid=%u gid=%u", cred.uid, cred.gid);

    /* Other getsockopt options and accept4 without a peer address run untrapped */
    int stype = 0;
    socklen_t stlen = sizeof(stype);
    CHECK(getsockopt(acc, SOL_SOCKET, SO_TYPE, &stype, &stlen) == 0 && stype == SOCK_STREAM,
          "SO_TYPE=%d", stype);
    int cli2 = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(cli2 >= 0, "cli2 socket");
    CHECK(connect(cli2, (struct sockaddr *)&sa, sizeof(sa)) == 0, "cli2 connect");
    int acc2 = accept4(srv, NULL, NULL, SOCK_CLOEXEC);
    CHECK(acc2 >= 0, "accept4(NULL addr)");
    CHECK(fcntl(acc2, F_GETFD) & FD_CLOEXEC, "accept4 lost SOCK_CLOEXEC");
    clen = sizeof(cred);
    CHECK(getsockopt(acc2, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 &&
          cred.uid == 0 && cred.gid == 0, "acc2 SO_PEERCRED uid=%u gid=%u", cred.uid, cred.gid);
    close(acc2);
    close(cli2);

    close(acc);
    close(cli);
    close(srv);
    unlink(spath);

    /* Short-buffer regression on a normal (non-long) AF_UNIX path whose host path
     * (<rootfs>/tmp/...) exceeds the caller's small buffer before detranslation */
    const char *npath = "/tmp/normal_short_buf.sock";
    unlink(npath);
    int nsrv = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(nsrv >= 0, "normal AF_UNIX socket");
    struct sockaddr_un nsa = { .sun_family = AF_UNIX };
    strncpy(nsa.sun_path, npath, sizeof(nsa.sun_path) - 1);
    CHECK(bind(nsrv, (struct sockaddr *)&nsa, sizeof(nsa)) == 0, "normal AF_UNIX bind");
    memset(short_box.buf, 0, sizeof(short_box.buf));
    memset(short_box.canary, 0xA5, sizeof(short_box.canary));
    short_len = 12;
    CHECK(getsockname(nsrv, (struct sockaddr *)short_box.buf, &short_len) == 0,
          "normal short getsockname failed");
    CHECK(short_len == (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(npath) + 1),
          "normal short getsockname full length mismatch: got %u", short_len);
    for (size_t i = 12; i < sizeof(short_box.buf); i++)
        CHECK(short_box.buf[i] == 0, "normal short getsockname wrote past orig_cap at %zu!", i);
    for (size_t i = 0; i < sizeof(short_box.canary); i++)
        CHECK(short_box.canary[i] == 0xA5, "normal short getsockname overflowed canary at +%zu!", i);
    CHECK(memcmp(short_box.buf + offsetof(struct sockaddr_un, sun_path), npath,
                 12 - offsetof(struct sockaddr_un, sun_path)) == 0,
          "normal short getsockname truncated prefix mismatch");
    close(nsrv);
    unlink(npath);

    /* recvfrom with a source buffer detranslates the sender path; recv (NULL) is untrapped;
     * sendmsg onto >108B host AF_UNIX datagram socket shares unified bounds check */
    const char *dsrv = spath;
    const char *dcli = "/tmp/dg_cli.sock";
    unlink(dsrv);
    unlink(dcli);
    int ds = socket(AF_UNIX, SOCK_DGRAM, 0);
    int dc = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(ds >= 0 && dc >= 0, "dgram sockets");
    struct sockaddr_un dsa = { .sun_family = AF_UNIX };
    struct sockaddr_un dca = { .sun_family = AF_UNIX };
    strncpy(dsa.sun_path, dsrv, sizeof(dsa.sun_path) - 1);
    strncpy(dca.sun_path, dcli, sizeof(dca.sun_path) - 1);
    CHECK(bind(ds, (struct sockaddr *)&dsa, sizeof(dsa)) == 0, "dgram bind srv");
    CHECK(bind(dc, (struct sockaddr *)&dca, sizeof(dca)) == 0, "dgram bind cli");
    CHECK(sendto(dc, "x", 1, 0, (struct sockaddr *)&dsa, sizeof(dsa)) == 1, "dgram sendto x");
    struct sockaddr_un from;
    socklen_t flen = sizeof(from);
    char dbuf[4];
    CHECK(recvfrom(ds, dbuf, sizeof(dbuf), 0, (struct sockaddr *)&from, &flen) == 1 &&
          dbuf[0] == 'x', "recvfrom(addr)");
    CHECK(strcmp(from.sun_path, dcli) == 0, "recvfrom leaked host path: %s", from.sun_path);
    char mch = 'z';
    struct iovec miov = { .iov_base = &mch, .iov_len = 1 };
    struct msghdr mh = { .msg_name = &dsa, .msg_namelen = sizeof(dsa), .msg_iov = &miov, .msg_iovlen = 1 };
    CHECK(sendmsg(dc, &mh, 0) == 1, "dgram sendmsg long AF_UNIX");
    CHECK(recv(ds, dbuf, sizeof(dbuf), 0) == 1 && dbuf[0] == 'z', "recv(NULL addr)");
    close(dc);
    close(ds);
    unlink(dcli);
    unlink(dsrv);

    /* socket(AF_NETLINK) stays trapped (fake NETLINK_ROUTE when the host blocks it);
     * the AF_UNIX sockets above take the untrapped path */
    int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0 /* NETLINK_ROUTE */);
    CHECK(nl >= 0, "AF_NETLINK socket");
    close(nl);

    printf("  [PASS] Suite 4: Long AF_UNIX sun_path (>108B host), short-buffer bounds & SO_PEERCRED\n");
}

/* 5. 12-Thread Concurrent SIGSYS Trap + SIMD/GPR Canary + Code-Integrity Audit */
static pthread_barrier_t g_bar;
static volatile int g_churn_stop = 0;

/* Fresh inline-asm `svc #0` wrapper that verifies caller-saved x9..x17 AND
 * SIMD d0..d16 survive kernel SECCOMP_RET_TRAP (SIGSYS) without any .text mutation! */
__attribute__((noinline))
static long canary_svc_stat(const char *path, struct stat *st, uint64_t seed, uintptr_t *out_svc_pc) {
    uint64_t c9  = seed ^ 0x1111111111111111ULL;
    uint64_t c10 = seed ^ 0x2222222222222222ULL;
    uint64_t c16 = seed ^ 0x6666666666666666ULL;
    uint64_t c17 = seed ^ 0x7777777777777777ULL;
    uint64_t fd0 = seed ^ 0xaaaaaaaaaaaaaaaaULL;
    uint64_t fd1 = seed ^ 0x5555555555555555ULL;
    uint64_t fd16 = seed ^ 0xf0f0f0f0f0f0f0f0ULL;

    register long x0 asm("x0") = AT_FDCWD;
    register long x1 asm("x1") = (long)path;
    register long x2 asm("x2") = (long)st;
    register long x3 asm("x3") = 0;
    register long x8 asm("x8") = __NR_newfstatat;
    register uint64_t r9  asm("x9")  = c9;
    register uint64_t r10 asm("x10") = c10;
    register uint64_t r16 asm("x16") = c16;
    register uint64_t r17 asm("x17") = c17;

    uint64_t out_d0, out_d1, out_d16;
    uintptr_t svc_pc;
    asm volatile(
        "fmov d0, %[fd0]\n\t"
        "fmov d1, %[fd1]\n\t"
        "fmov d16, %[fd16]\n\t"
        "1: svc #0\n\t"
        "adr %[spc], 1b\n\t"
        "fmov %[od0], d0\n\t"
        "fmov %[od1], d1\n\t"
        "fmov %[od16], d16\n\t"
        : "+r"(x0), "+r"(r9), "+r"(r10), "+r"(r16), "+r"(r17),
          [od0] "=r"(out_d0), [od1] "=r"(out_d1), [od16] "=r"(out_d16),
          [spc] "=r"(svc_pc)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x8),
          [fd0] "r"(fd0), [fd1] "r"(fd1), [fd16] "r"(fd16)
        : "memory", "v0", "v1", "v16"
    );

    if (r9 != c9 || r10 != c10 || r16 != c16 || r17 != c17 ||
        out_d0 != fd0 || out_d1 != fd1 || out_d16 != fd16) {
        fprintf(stderr, "REGISTER CORRUPTION across svc! r16=%lx/%lx d0=%lx/%lx\n",
                r16, c16, out_d0, fd0);
        abort();
    }
    if (out_svc_pc)
        *out_svc_pc = svc_pc;
    return x0;
}

static void *trap_race_worker(void *arg) {
    uint64_t tid = (uint64_t)(uintptr_t)arg;
    pthread_barrier_wait(&g_bar);
    struct stat st;
    uintptr_t svc_pc = 0;
    for (int i = 0; i < 4000; i++) {
        long r = canary_svc_stat("/etc/vroot_marker", &st, (tid << 32) ^ (uint64_t)i, &svc_pc);
        CHECK(r == 0 && st.st_uid == 0, "canary_svc_stat r=%ld", r);
    }
    CHECK(*(const uint32_t *)svc_pc == 0xd4000001U,
          "svc #0 instruction at %p was modified: 0x%08x", (void *)svc_pc, *(const uint32_t *)svc_pc);
    return NULL;
}

static void *dircache_churner(void *arg) {
    (void)arg;
    pthread_barrier_wait(&g_bar);
    char d1[64], d2[64];
    int n = 0;
    while (!__atomic_load_n(&g_churn_stop, __ATOMIC_ACQUIRE)) {
        snprintf(d1, sizeof(d1), "/tmp/churn_a_%d", n & 7);
        snprintf(d2, sizeof(d2), "/tmp/churn_b_%d", n & 7);
        mkdir(d1, 0755);
        rename(d1, d2);
        rmdir(d2);
        n++;
    }
    return NULL;
}

static void verify_clean_exec_mappings(void) {
    FILE *fp = fopen("/proc/self/smaps", "r");
    CHECK(fp != NULL, "fopen /proc/self/smaps");
    char line[1024];
    bool in_exec = false;
    char cur_hdr[1024] = {0};
    int exec_vmas = 0;

    while (fgets(line, sizeof(line), fp)) {
        unsigned long lo = 0, hi = 0;
        char perms[8] = {0}, path[512] = {0};
        int n = sscanf(line, "%lx-%lx %7s %*s %*s %*s %511[^\n]", &lo, &hi, perms, path);
        if (n >= 3 && strchr(perms, 'r') && (perms[3] == 'p' || perms[3] == 's')) {
            in_exec = (perms[2] == 'x');
            if (in_exec) {
                exec_vmas++;
                snprintf(cur_hdr, sizeof(cur_hdr), "%s", line);
                CHECK(perms[1] != 'w', "found W+X mapping: %s", line);
                const char *p = path;
                while (*p == ' ' || *p == '\t')
                    p++;
                CHECK(*p == '/' || strcmp(p, "[vdso]") == 0,
                      "found anonymous executable mapping: %s", line);
            }
            continue;
        }
        if (in_exec && strncmp(line, "Anonymous:", 10) == 0) {
            unsigned long anon_kb = 0;
            sscanf(line + 10, "%lu", &anon_kb);
            CHECK(anon_kb == 0, "code segment has CoW anonymous pages (%lu kB): %s", anon_kb, cur_hdr);
        }
    }
    fclose(fp);
    CHECK(exec_vmas >= 2, "expected executable VMAs in /proc/self/smaps, got %d", exec_vmas);
}

static void test_trap_concurrency_and_code_integrity(void) {
    const int NWORK = 12;
    pthread_t th[NWORK], ch;
    pthread_barrier_init(&g_bar, NULL, NWORK + 1);
    g_churn_stop = 0;

    for (int i = 0; i < NWORK; i++)
        CHECK(pthread_create(&th[i], NULL, trap_race_worker, (void *)(uintptr_t)(i + 1)) == 0, "pthread");
    CHECK(pthread_create(&ch, NULL, dircache_churner, NULL) == 0, "churner");

    for (int i = 0; i < NWORK; i++)
        CHECK(pthread_join(th[i], NULL) == 0, "join");
    __atomic_store_n(&g_churn_stop, 1, __ATOMIC_RELEASE);
    pthread_join(ch, NULL);
    pthread_barrier_destroy(&g_bar);

    verify_clean_exec_mappings();
    printf("  [PASS] Suite 5: 12-thread SIGSYS concurrency, SIMD/GPR canary & zero-dirty .text integrity\n");
}

/* 6. Async-Signal Reentrancy + FIFO Blocking Interrupt & siglongjmp */
static volatile int g_sig_reentrant_hits = 0;
static volatile int g_sigchld_fired = 0;
static sigjmp_buf g_fifo_jmp;

static void sigchld_tracker(int sig) {
    (void)sig;
    g_sigchld_fired = 1;
}

static void reentrant_sigusr1(int sig) {
    (void)sig;
    struct stat st;
    struct sigaction osa;
    if (stat("/etc/vroot_marker", &st) == 0 && st.st_uid == 0 &&
        getuid() == 0 && sigaction(SIGSYS, NULL, &osa) == 0)
        g_sig_reentrant_hits++;
}

static void fifo_sigusr2(int sig) {
    (void)sig;
    siglongjmp(g_fifo_jmp, 42);
}

struct sig_spam_arg { pid_t pid; pid_t tid; volatile int stop; };
static void *sig_spammer(void *p) {
    struct sig_spam_arg *a = (struct sig_spam_arg *)p;
    for (int i = 0; i < 1500 && !a->stop; i++) {
        syscall(SYS_tgkill, a->pid, a->tid, SIGUSR1);
        usleep(50);
    }
    return NULL;
}

static void *fifo_poker(void *p) {
    struct sig_spam_arg *a = (struct sig_spam_arg *)p;
    usleep(30000);
    syscall(SYS_tgkill, a->pid, a->tid, SIGUSR2);
    return NULL;
}

static void test_signal_reentrancy_and_fifo_eintr(void) {
    struct sigaction sa = { .sa_handler = reentrant_sigusr1, .sa_flags = SA_NODEFER };
    /* Explicitly set all bits (including SIGSYS!) in sa_mask: vroot MUST strip SIGSYS
     * during rt_sigaction so cold SECCOMP_RET_TRAP syscalls inside the handler never
     * trigger kernel force_sig_seccomp SIG_DFL termination ("Bad system call"). */
    sigfillset(&sa.sa_mask);
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0, "sigaction SIGUSR1");

    struct sig_spam_arg arg = { getpid(), (pid_t)syscall(SYS_gettid), 0 };
    pthread_t sp;
    CHECK(pthread_create(&sp, NULL, sig_spammer, &arg) == 0, "spammer");

    char buf[256];
    for (int i = 0; i < 8000; i++) {
        int fd = open("/etc/vroot_marker", O_RDONLY);
        if (fd >= 0) close(fd);
        getcwd(buf, sizeof(buf));
        /* Stress cred_seq / cred_lock & sig_lock writer windows under async SIGUSR1 */
        CHECK(syscall(SYS_setresuid, 0, 0, 0) == 0, "setresuid(0,0,0)");
        struct sigaction osa;
        CHECK(sigaction(SIGSYS, NULL, &osa) == 0, "sigaction(SIGSYS)");
    }
    arg.stop = 1;
    pthread_join(sp, NULL);
    CHECK(g_sig_reentrant_hits > 50, "expected nested signal hits, got %d", g_sig_reentrant_hits);

    /* Blocking FIFO open interrupted by SIGUSR2 + siglongjmp */
    unlink("/tmp/test_fifo");
    CHECK(mkfifo("/tmp/test_fifo", 0600) == 0, "mkfifo");
    struct sigaction sa2 = { .sa_handler = fifo_sigusr2 };
    CHECK(sigaction(SIGUSR2, &sa2, NULL) == 0, "sigaction SIGUSR2");

    pthread_t pk;
    if (sigsetjmp(g_fifo_jmp, 1) == 0) {
        CHECK(pthread_create(&pk, NULL, fifo_poker, &arg) == 0, "poker");
        int ffd = open("/tmp/test_fifo", O_RDONLY); /* blocks until SIGUSR2! */
        if (ffd >= 0) close(ffd);
        CHECK(0, "FIFO open was not interrupted by SIGUSR2!");
    }
    pthread_join(pk, NULL);
    unlink("/tmp/test_fifo");

    /* Verify rt_sigprocmask persists across SIGSYS rt_sigreturn (regression test for
     * Go runtime_BeforeFork "signal 17 received during fork"!). */
    g_sigchld_fired = 0;
    struct sigaction sachld = { .sa_handler = sigchld_tracker };
    CHECK(sigaction(SIGCHLD, &sachld, NULL) == 0, "sigaction SIGCHLD");

    sigset_t chld_mask, old_mask, cur_mask;
    sigemptyset(&chld_mask);
    sigaddset(&chld_mask, SIGCHLD);
    CHECK(sigprocmask(SIG_BLOCK, &chld_mask, &old_mask) == 0, "sigprocmask block SIGCHLD");
    CHECK(sigprocmask(SIG_BLOCK, NULL, &cur_mask) == 0, "sigprocmask query");
    CHECK(sigismember(&cur_mask, SIGCHLD) == 1, "SIGCHLD was NOT blocked after rt_sigprocmask!");

    pid_t cpid = fork();
    CHECK(cpid >= 0, "fork under blocked SIGCHLD");
    if (cpid == 0)
        _exit(0);
    int cst = 0;
    usleep(5000);
    /* SIGCHLD MUST remain pending while blocked! */
    CHECK(g_sigchld_fired == 0, "SIGCHLD fired while blocked during fork window!");
    CHECK(sigprocmask(SIG_SETMASK, &old_mask, NULL) == 0, "sigprocmask restore");
    usleep(1000);
    CHECK(g_sigchld_fired == 1, "SIGCHLD did not fire after unmasking!");
    waitpid(cpid, &cst, 0);
    struct sigaction sadfl = { .sa_handler = SIG_DFL };
    sigaction(SIGCHLD, &sadfl, NULL);

    /* Verify SIGSYS is still functional after siglongjmp! */
    struct stat st;
    CHECK(stat("/etc/vroot_marker", &st) == 0 && st.st_uid == 0, "post-siglongjmp stat failed");

    printf("  [PASS] Suite 6: Async-signal reentrancy (%d nested traps), rt_sigprocmask & FIFO siglongjmp\n",
           g_sig_reentrant_hits);
}

/* 7. Multithreaded Non-Leader execve (de_thread) + FD_CLOEXEC + posix_spawn Shebang */
static void *bg_parked_thread(void *arg) {
    (void)arg;
    struct pollfd pfd = { .fd = -1, .events = 0 };
    poll(&pfd, 1, 10000);
    return NULL;
}

static void *nonleader_exec_thread(void *arg) {
    (void)arg;
    usleep(10000);
    char *argv[] = { "/test/shebang_test.sh", "hello_from_thread_exec", NULL };
    execve("/test/shebang_test.sh", argv, environ);
    _exit(99);
}

static void test_multithread_exec_and_spawn(void) {
    int pfd[2];
    CHECK(pipe2(pfd, O_CLOEXEC) == 0, "pipe2 O_CLOEXEC");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(pfd[0]);
        /* Keep pfd[1] open with O_CLOEXEC: real kernel execve must close it! */
        pthread_t bg[6], ex;
        for (int i = 0; i < 6; i++)
            pthread_create(&bg[i], NULL, bg_parked_thread, NULL);
        pthread_create(&ex, NULL, nonleader_exec_thread, NULL);
        pause();
        _exit(98);
    }
    close(pfd[1]);
    char dummy;
    /* EOF on pfd[0] proves FD_CLOEXEC closed on non-leader thread's execve */
    CHECK(read(pfd[0], &dummy, 1) == 0, "O_CLOEXEC fd was not closed on multithreaded execve!");
    close(pfd[0]);

    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 42,
          "multithread shebang exec exit=%d", WEXITSTATUS(st));

    /* posix_spawn (clone3 CLONE_VM|CLONE_VFORK) burst */
    for (int i = 0; i < 30; i++) {
        pid_t spid = 0;
        char *sargv[] = { "/test/shebang_test.sh", "spawn", NULL };
        int rc = posix_spawn(&spid, "/test/shebang_test.sh", NULL, NULL, sargv, environ);
        CHECK(rc == 0, "posix_spawn rc=%d", rc);
        CHECK(waitpid(spid, &st, 0) == spid && WIFEXITED(st) && WEXITSTATUS(st) == 42,
              "posix_spawn status");
    }

    /* FD-pinned execveat(AT_EMPTY_PATH) on an unlinked ELF + zero handoff/elf/interp FD leak */
    {
        const char *copy_path = "/tmp/unlinked_exec_sh";
        unlink(copy_path);
        int sfd = open("/bin/sh", O_RDONLY);
        CHECK(sfd >= 0, "open /bin/sh");
        int dfd = open(copy_path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
        CHECK(dfd >= 0, "create %s", copy_path);
        char cbuf[8192];
        ssize_t n;
        while ((n = read(sfd, cbuf, sizeof(cbuf))) > 0) {
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = write(dfd, cbuf + off, (size_t)(n - off));
                CHECK(w > 0, "write %s", copy_path);
                off += w;
            }
        }
        CHECK(n == 0, "read /bin/sh");
        close(sfd);
        close(dfd);

        int efd = open(copy_path, O_RDONLY | O_CLOEXEC);
        CHECK(efd >= 0, "open %s", copy_path);
        CHECK(unlink(copy_path) == 0, "unlink %s", copy_path);

        pid_t upid = fork();
        CHECK(upid >= 0, "fork unlinked exec");
        if (upid == 0) {
            char *uargv[] = {
                "unlinked_sh", "-c",
                "for f in /proc/self/fd/*; do b=${f##*/}; [ \"$b\" -ge 10 ] && exit 77; done; exit 55",
                NULL
            };
            syscall(__NR_execveat, efd, "", uargv, environ, AT_EMPTY_PATH);
            _exit(96);
        }
        close(efd);
        int ust = 0;
        CHECK(waitpid(upid, &ust, 0) == upid && WIFEXITED(ust) && WEXITSTATUS(ust) == 55,
              "unlinked execveat/fd-leak exit=%d", WIFEXITED(ust) ? WEXITSTATUS(ust) : -1);
    }

    printf("  [PASS] Suite 7: Multithreaded execve, FD_CLOEXEC, posix_spawn & FD-pinned unlinked execveat\n");
}

int main(void) {
    printf("=== Running vroot In-Container Torture & Invariant Suite ===\n");
    test_vfs_and_proc();
    test_l2s_hardlinks();
    test_creds_and_vfork();
    test_long_unix_socket();
    test_trap_concurrency_and_code_integrity();
    test_signal_reentrancy_and_fifo_eintr();
    test_multithread_exec_and_spawn();
    printf("=== ALL 7 TORTURE SUITES PASSED ===\n");
    return 0;
}
