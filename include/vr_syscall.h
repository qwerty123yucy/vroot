#ifndef VR_SYSCALL_H
#define VR_SYSCALL_H

#include "vr_types.h"

/* Stable Linux AArch64 syscall numbers (asm-generic/unistd.h) */
#define __NR_setxattr           5
#define __NR_lsetxattr          6
#define __NR_fsetxattr          7
#define __NR_getxattr           8
#define __NR_lgetxattr          9
#define __NR_fgetxattr          10
#define __NR_listxattr          11
#define __NR_llistxattr         12
#define __NR_flistxattr         13
#define __NR_removexattr        14
#define __NR_lremovexattr       15
#define __NR_fremovexattr       16
#define __NR_getcwd             17
#define __NR_dup                23
#define __NR_dup3               24
#define __NR_fcntl              25
#define __NR_inotify_init1      26
#define __NR_inotify_add_watch  27
#define __NR_ioctl              29
#define __NR_mknodat            33
#define __NR_mkdirat            34
#define __NR_unlinkat           35
#define __NR_symlinkat          36
#define __NR_linkat             37
#define __NR_renameat           38
#define __NR_umount2            39
#define __NR_mount              40
#define __NR_pivot_root         41
#define __NR_statfs             43
#define __NR_fstatfs            44
#define __NR_truncate           45
#define __NR_ftruncate          46
#define __NR_faccessat          48
#define __NR_chdir              49
#define __NR_fchdir             50
#define __NR_chroot             51
#define __NR_fchmod             52
#define __NR_fchmodat           53
#define __NR_fchownat           54
#define __NR_fchown             55
#define __NR_openat             56
#define __NR_close              57
#define __NR_pipe2              59
#define __NR_quotactl           60
#define __NR_getdents64         61
#define __NR_lseek              62
#define __NR_read               63
#define __NR_write              64
#define __NR_readv              65
#define __NR_writev             66
#define __NR_pread64            67
#define __NR_pwrite64           68
#define __NR_readlinkat         78
#define __NR_newfstatat         79
#define __NR_fstat              80
#define __NR_utimensat          88
#define __NR_acct               89
#define __NR_capget             90
#define __NR_capset             91
#define __NR_exit               93
#define __NR_exit_group         94
#define __NR_set_robust_list    99
#define __NR_clock_gettime      113
#define __NR_sched_setaffinity  122
#define __NR_sched_getaffinity  123
#define __NR_kill               129
#define __NR_tkill              130
#define __NR_tgkill             131
#define __NR_sigaltstack        132
#define __NR_rt_sigaction       134
#define __NR_rt_sigprocmask     135
#define __NR_rt_sigreturn       139
#define __NR_setregid           143
#define __NR_setgid             144
#define __NR_setreuid           145
#define __NR_setuid             146
#define __NR_setresuid          147
#define __NR_getresuid          148
#define __NR_setresgid          149
#define __NR_getresgid          150
#define __NR_setfsuid           151
#define __NR_setfsgid           152
#define __NR_getpgid            155
#define __NR_getgroups          158
#define __NR_setgroups          159
#define __NR_uname              160
#define __NR_sethostname        161
#define __NR_setdomainname      162
#define __NR_umask              166
#define __NR_prctl              167
#define __NR_getpid             172
#define __NR_getppid            173
#define __NR_getuid             174
#define __NR_geteuid            175
#define __NR_getgid             176
#define __NR_getegid            177
#define __NR_gettid             178
#define __NR_sysinfo            179
#define __NR_mq_open            180
#define __NR_mq_unlink          181
#define __NR_msgget             186
#define __NR_semget             190
#define __NR_shmget             194
#define __NR_socket             198
#define __NR_socketpair         199
#define __NR_bind               200
#define __NR_listen             201
#define __NR_accept             202
#define __NR_connect            203
#define __NR_getsockname        204
#define __NR_getpeername        205
#define __NR_sendto             206
#define __NR_recvfrom           207
#define __NR_setsockopt         208
#define __NR_getsockopt         209
#define __NR_sendmsg            211
#define __NR_recvmsg            212
#define __NR_brk                214
#define __NR_munmap             215
#define __NR_clone              220
#define __NR_execve             221
#define __NR_mmap               222
#define __NR_mprotect           226
#define __NR_msync              227
#define __NR_madvise            233
#define __NR_swapon             224
#define __NR_swapoff            225
#define __NR_wait4              260
#define __NR_prlimit64          261
#define __NR_fanotify_mark      263
#define __NR_name_to_handle_at  264
#define __NR_open_by_handle_at  265
#define __NR_sendmmsg           269
#define __NR_renameat2          276
#define __NR_seccomp            277
#define __NR_getrandom          278
#define __NR_memfd_create       279
#define __NR_execveat           281
#define __NR_statx              291
#define __NR_rseq               293
#define __NR_recvmmsg           243
#define __NR_accept4            242
#define __NR_io_uring_setup     425
#define __NR_io_uring_enter     426
#define __NR_io_uring_register  427
#define __NR_open_tree          428
#define __NR_move_mount         429
#define __NR_fsopen             430
#define __NR_fsconfig           431
#define __NR_fsmount            432
#define __NR_fspick             433
#define __NR_clone3             435
#define __NR_openat2            437
#define __NR_pidfd_getfd        438
#define __NR_faccessat2         439
#define __NR_mount_setattr      442
#define __NR_quotactl_fd        443
#define __NR_fchmodat2          452
#define __NR_statmount          457
#define __NR_listmount          458
#define __NR_open_tree_attr     467
#define __NR_setxattrat         463
#define __NR_getxattrat         464
#define __NR_listxattrat        465
#define __NR_removexattrat      466

/* Gate symbols in src/start.S — allowlisted by seccomp-BPF IP check */
extern char __vr_gate_start[];
extern char __vr_gate_end[];
extern char __vr_image_start[];
extern char __vr_image_end[];

long vr_gate_syscall6(long a0, long a1, long a2, long a3, long a4, long a5, long nr);
void vr_sigrestore(void);
void vr_enter_guest(uintptr_t sp, uintptr_t entry) __attribute__((noreturn));

#define VR_SYS0(nr) \
    vr_gate_syscall6(0, 0, 0, 0, 0, 0, (nr))
#define VR_SYS1(nr, a0) \
    vr_gate_syscall6((long)(a0), 0, 0, 0, 0, 0, (nr))
#define VR_SYS2(nr, a0, a1) \
    vr_gate_syscall6((long)(a0), (long)(a1), 0, 0, 0, 0, (nr))
#define VR_SYS3(nr, a0, a1, a2) \
    vr_gate_syscall6((long)(a0), (long)(a1), (long)(a2), 0, 0, 0, (nr))
#define VR_SYS4(nr, a0, a1, a2, a3) \
    vr_gate_syscall6((long)(a0), (long)(a1), (long)(a2), (long)(a3), 0, 0, (nr))
#define VR_SYS5(nr, a0, a1, a2, a3, a4) \
    vr_gate_syscall6((long)(a0), (long)(a1), (long)(a2), (long)(a3), (long)(a4), 0, (nr))
#define VR_SYS6(nr, a0, a1, a2, a3, a4, a5) \
    vr_gate_syscall6((long)(a0), (long)(a1), (long)(a2), (long)(a3), (long)(a4), (long)(a5), (nr))

static inline long sys_read(int fd, void *buf, size_t n) {
    return VR_SYS3(__NR_read, fd, buf, n);
}
static inline long sys_write(int fd, const void *buf, size_t n) {
    return VR_SYS3(__NR_write, fd, buf, n);
}
static inline long sys_pread64(int fd, void *buf, size_t n, off_t off) {
    return VR_SYS4(__NR_pread64, fd, buf, n, off);
}
static inline long sys_pwrite64(int fd, const void *buf, size_t n, off_t off) {
    return VR_SYS4(__NR_pwrite64, fd, buf, n, off);
}
static inline long sys_openat(int dfd, const char *path, int flags, mode_t mode) {
    return VR_SYS4(__NR_openat, dfd, path, flags, mode);
}
static inline long sys_close(int fd) {
    return VR_SYS1(__NR_close, fd);
}
static inline long sys_newfstatat(int dfd, const char *path, struct vr_stat *st, int flags) {
    return VR_SYS4(__NR_newfstatat, dfd, path, st, flags);
}
static inline long sys_fstat(int fd, struct vr_stat *st) {
    return VR_SYS2(__NR_fstat, fd, st);
}
static inline long sys_readlinkat(int dfd, const char *path, char *buf, size_t sz) {
    return VR_SYS4(__NR_readlinkat, dfd, path, buf, sz);
}
static inline void *sys_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    return (void *)VR_SYS6(__NR_mmap, addr, len, prot, flags, fd, off);
}
static inline bool vr_mmap_failed(const void *p) {
    return (uintptr_t)p >= (uintptr_t)-4095L;
}
static inline void vr_sync_icache(const void *addr, size_t len) {
    if (len == 0)
        return;
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    size_t dline = 4UL << ((ctr >> 16) & 0xfUL);
    size_t iline = 4UL << (ctr & 0xfUL);
    uintptr_t start = (uintptr_t)addr;
    uintptr_t end   = start + len;
    for (uintptr_t p = start & ~(dline - 1); p < end; p += dline)
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (uintptr_t p = start & ~(iline - 1); p < end; p += iline)
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish\n\tisb" ::: "memory");
}
static inline long sys_munmap(void *addr, size_t len) {
    return VR_SYS2(__NR_munmap, addr, len);
}
static inline long sys_mprotect(void *addr, size_t len, int prot) {
    return VR_SYS3(__NR_mprotect, addr, len, prot);
}
static inline pid_t sys_getpid(void) {
    return (pid_t)VR_SYS0(__NR_getpid);
}
static inline pid_t sys_gettid(void) {
    return (pid_t)VR_SYS0(__NR_gettid);
}
static inline uid_t sys_getuid_real(void) {
    return (uid_t)VR_SYS0(__NR_getuid);
}
static inline gid_t sys_getgid_real(void) {
    return (gid_t)VR_SYS0(__NR_getgid);
}
static inline __attribute__((noreturn)) void sys_exit_group(int code) {
    VR_SYS1(__NR_exit_group, code);
    __builtin_unreachable();
}

#endif /* VR_SYSCALL_H */
