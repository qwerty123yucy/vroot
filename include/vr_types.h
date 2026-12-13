#ifndef VR_TYPES_H
#define VR_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

typedef int64_t  ssize_t;
typedef int64_t  off_t;
typedef int32_t  pid_t;
typedef uint32_t uid_t;
typedef uint32_t gid_t;
typedef uint32_t mode_t;
typedef uint64_t dev_t;
typedef uint64_t ino_t;
typedef uint32_t socklen_t;

#define VR_PATH_MAX 4096
#define VR_BIND_PATH_MAX 1024
#define VR_NAME_MAX 255
#define VR_MAX_BINDS 32
#define VR_MAX_SYMLINKS 40

/* Standard errno values (AArch64 Linux generic) */
#define EPERM           1
#define ENOENT          2
#define ESRCH           3
#define EINTR           4
#define EIO             5
#define ENXIO           6
#define E2BIG           7
#define ENOEXEC         8
#define EBADF           9
#define ECHILD          10
#define EAGAIN          11
#define ENOMEM          12
#define EACCES          13
#define EFAULT          14
#define EBUSY           16
#define EEXIST          17
#define EXDEV           18
#define ENODEV          19
#define ENOTDIR         20
#define EISDIR          21
#define EINVAL          22
#define ENFILE          23
#define EMFILE          24
#define ENOTTY          25
#define ETXTBSY         26
#define EFBIG           27
#define ENOSPC          28
#define ESPIPE          29
#define EROFS           30
#define EMLINK          31
#define EPIPE           32
#define ERANGE          34
#define ENAMETOOLONG    36
#define ENOSYS          38
#define ENOTEMPTY       39
#define ELOOP           40
#define ENODATA         61
#define EOVERFLOW       75
#define EOPNOTSUPP      95
#define EAFNOSUPPORT    97
#define ECONNREFUSED    111

/* open / fcntl / at flags (AArch64 specific O_DIRECTORY/O_NOFOLLOW/O_LARGEFILE!) */
#define O_RDONLY        00000000
#define O_WRONLY        00000001
#define O_RDWR          00000002
#define O_ACCMODE       00000003
#define O_CREAT         00000100
#define O_EXCL          00000200
#define O_NOCTTY        00000400
#define O_TRUNC         00001000
#define O_APPEND        00002000
#define O_NONBLOCK      00004000
#define O_DIRECTORY     00040000 /* AArch64! (0200000 on x86, 040000 on arm64!) */
#define O_NOFOLLOW      00100000 /* AArch64! (0400000 on x86, 0100000 on arm64!) */
#define O_DIRECT        00200000
#define O_LARGEFILE     00400000
#define O_CLOEXEC       02000000
#define O_PATH          010000000
#define O_TMPFILE       (020000000 | O_DIRECTORY)

#define AT_FDCWD                (-100)
#define AT_SYMLINK_NOFOLLOW     0x100
#define AT_REMOVEDIR            0x200
#define AT_SYMLINK_FOLLOW       0x400
#define AT_NO_AUTOMOUNT         0x800
#define AT_EMPTY_PATH           0x1000
#define AT_EACCESS              0x200

#define F_DUPFD         0
#define F_GETFD         1
#define F_SETFD         2
#define F_GETFL         3
#define F_DUPFD_CLOEXEC 1030
#define FD_CLOEXEC      1

#define R_OK 4
#define W_OK 2
#define X_OK 1
#define F_OK 0

/* File mode bits */
#define S_IFMT   0170000
#define S_IFSOCK 0140000
#define S_IFLNK  0120000
#define S_IFREG  0100000
#define S_IFBLK  0060000
#define S_IFDIR  0040000
#define S_IFCHR  0020000
#define S_IFIFO  0010000
#define S_ISUID  0004000
#define S_ISGID  0002000
#define S_ISVTX  0001000

#define S_ISLNK(m)  (((m) & S_IFMT) == S_IFLNK)
#define S_ISREG(m)  (((m) & S_IFMT) == S_IFREG)
#define S_ISDIR(m)  (((m) & S_IFMT) == S_IFDIR)
#define S_ISCHR(m)  (((m) & S_IFMT) == S_IFCHR)
#define S_ISBLK(m)  (((m) & S_IFMT) == S_IFBLK)
#define S_ISSOCK(m) (((m) & S_IFMT) == S_IFSOCK)

/* mmap / mprotect / memfd */
#define PROT_NONE       0x0
#define PROT_READ       0x1
#define PROT_WRITE      0x2
#define PROT_EXEC       0x4

#define MAP_SHARED          0x01
#define MAP_PRIVATE         0x02
#define MAP_FIXED           0x10
#define MAP_ANONYMOUS       0x20
#define MAP_NORESERVE       0x4000
#define MAP_FIXED_NOREPLACE 0x100000
#define MAP_FAILED          ((void *)-1L)

#define MADV_DONTFORK   10
#define MS_ASYNC        1

#define MFD_CLOEXEC     0x0001U
#define MFD_ALLOW_SEALING 0x0002U

/* renameat2 flags */
#define RENAME_NOREPLACE (1U << 0)
#define RENAME_EXCHANGE  (1U << 1)

/* openat2 struct open_how */
struct vr_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};
#define RESOLVE_NO_XDEV         0x01
#define RESOLVE_NO_MAGICLINKS   0x02
#define RESOLVE_NO_SYMLINKS     0x04
#define RESOLVE_BENEATH         0x08
#define RESOLVE_IN_ROOT         0x10
#define RESOLVE_CACHED          0x20

/* AArch64 generic struct stat (128 bytes) */
struct vr_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t __pad1;
    int64_t  st_size;
    int32_t  st_blksize;
    int32_t  __pad2;
    int64_t  st_blocks;
    int64_t  st_atime_sec;
    uint64_t st_atime_nsec;
    int64_t  st_mtime_sec;
    uint64_t st_mtime_nsec;
    int64_t  st_ctime_sec;
    uint64_t st_ctime_nsec;
    uint32_t __unused4;
    uint32_t __unused5;
};

/* struct statx (256 bytes) */
struct vr_statx_timestamp {
    int64_t  tv_sec;
    uint32_t tv_nsec;
    int32_t  __reserved;
};

struct vr_statx {
    uint32_t stx_mask;
    uint32_t stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink;
    uint32_t stx_uid;
    uint32_t stx_gid;
    uint16_t stx_mode;
    uint16_t __spare0[1];
    uint64_t stx_ino;
    uint64_t stx_size;
    uint64_t stx_blocks;
    uint64_t stx_attributes_mask;
    struct vr_statx_timestamp stx_atime;
    struct vr_statx_timestamp stx_btime;
    struct vr_statx_timestamp stx_ctime;
    struct vr_statx_timestamp stx_mtime;
    uint32_t stx_rdev_major;
    uint32_t stx_rdev_minor;
    uint32_t stx_dev_major;
    uint32_t stx_dev_minor;
    uint64_t stx_mnt_id;
    uint32_t stx_dio_mem_align;
    uint32_t stx_dio_offset_align;
    uint64_t __spare3[12];
};

#define STATX_TYPE   0x00000001U
#define STATX_MODE   0x00000002U
#define STATX_NLINK  0x00000004U
#define STATX_UID    0x00000008U
#define STATX_GID    0x00000010U
#define STATX_INO    0x00000100U
#define STATX_SIZE   0x00000200U

/* AArch64 statfs (120 bytes) */
struct vr_statfs {
    int64_t  f_type;
    int64_t  f_bsize;
    uint64_t f_blocks;
    uint64_t f_bfree;
    uint64_t f_bavail;
    uint64_t f_files;
    uint64_t f_ffree;
    struct { int32_t val[2]; } f_fsid;
    int64_t  f_namelen;
    int64_t  f_frsize;
    int64_t  f_flags;
    int64_t  f_spare[4];
};
#define TMPFS_MAGIC 0x01021994L

/* Linux dirent64 */
struct vr_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
};

/* Signals & AArch64 ucontext */
#define SIGHUP    1
#define SIGINT    2
#define SIGQUIT   3
#define SIGILL    4
#define SIGTRAP   5
#define SIGABRT   6
#define SIGBUS    7
#define SIGFPE    8
#define SIGKILL   9
#define SIGSEGV   11
#define SIGPIPE   13
#define SIGALRM   14
#define SIGTERM   15
#define SIGCHLD   17
#define SIGCONT   18
#define SIGSTOP   19
#define SIGTSTP   20
#define SIGTTIN   21
#define SIGTTOU   22
#define SIGSYS    31

#define SIG_DFL ((void *)0L)
#define SIG_IGN ((void *)1L)

#define SA_NOCLDSTOP 0x00000001UL
#define SA_NOCLDWAIT 0x00000002UL
#define SA_SIGINFO   0x00000004UL
#define SA_RESTORER  0x04000000UL
#define SA_ONSTACK   0x08000000UL
#define SA_RESTART   0x10000000UL
#define SA_NODEFER   0x40000000UL

#define SIG_BLOCK   0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2

typedef struct {
    uint64_t sig[1];
} vr_sigset_t;

struct vr_ksigaction {
    void        *handler;
    unsigned long flags;
    void        *restorer;
    vr_sigset_t  mask;
};

typedef struct vr_siginfo {
    int32_t si_signo;
    int32_t si_errno;
    int32_t si_code;
    int32_t __pad0;
    union {
        int32_t _pad[28];
        struct {
            void    *_call_addr;
            int32_t  _syscall;
            uint32_t _arch;
        } _sigsys;
    } _sifields;
} vr_siginfo_t;

#define vr_si_call_addr _sifields._sigsys._call_addr
#define vr_si_syscall   _sifields._sigsys._syscall
#define vr_si_arch      _sifields._sigsys._arch
#define SYS_SECCOMP     1

typedef struct {
    void    *ss_sp;
    int32_t  ss_flags;
    int32_t  __pad;
    uint64_t ss_size;
} vr_stack_t;

/* Exact AArch64 kernel struct ucontext layout (arch/arm64/include/uapi/asm/ucontext.h) */
struct vr_sigcontext {
    uint64_t fault_address;
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
    uint8_t  __reserved[4096] __attribute__((aligned(16)));
};

struct vr_ucontext {
    unsigned long        uc_flags;
    struct vr_ucontext  *uc_link;
    vr_stack_t           uc_stack;
    vr_sigset_t          uc_sigmask;
    uint8_t              __unused[1024 / 8 - sizeof(vr_sigset_t)];
    struct vr_sigcontext uc_mcontext;
};

/* Seccomp & BPF */
#define PR_SET_NAME             15
#define PR_GET_SECCOMP          21
#define PR_SET_SECCOMP          22
#define PR_SET_CHILD_SUBREAPER  36
#define PR_SET_NO_NEW_PRIVS     38
#define PR_GET_NO_NEW_PRIVS     39

#define SECCOMP_MODE_FILTER     2
#define SECCOMP_SET_MODE_FILTER 1

#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#define SECCOMP_RET_KILL_THREAD  0x00000000U
#define SECCOMP_RET_TRAP         0x00030000U
#define SECCOMP_RET_ERRNO        0x00050000U
#define SECCOMP_RET_ALLOW        0x7fff0000U

#define AUDIT_ARCH_AARCH64       0xc00000b7U

struct vr_seccomp_data {
    int32_t  nr;
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t args[6];
};

struct vr_sock_filter {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
};

struct vr_sock_fprog {
    uint16_t               len;
    struct vr_sock_filter *filter;
};

#define BPF_LD   0x00
#define BPF_W    0x00
#define BPF_ABS  0x20
#define BPF_JMP  0x05
#define BPF_JA   0x00
#define BPF_JEQ  0x10
#define BPF_JGT  0x20
#define BPF_JGE  0x30
#define BPF_JSET 0x40
#define BPF_K    0x00
#define BPF_RET  0x06

#define VR_BPF_STMT(code, k)          ((struct vr_sock_filter){ (code), 0, 0, (uint32_t)(k) })
#define VR_BPF_JUMP(code, k, jt, jf)  ((struct vr_sock_filter){ (code), (jt), (jf), (uint32_t)(k) })

/* utsname */
struct vr_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

/* sockets */
#define AF_UNIX     1
#define AF_INET     2
#define AF_INET6    10
#define AF_NETLINK  16

#define SOCK_STREAM 1
#define SOCK_DGRAM  2
#define SOCK_RAW    3
#define SOCK_NONBLOCK 00004000
#define SOCK_CLOEXEC  02000000

#define SOL_SOCKET  1
#define SO_PEERCRED 17

#define NETLINK_ROUTE 0

struct vr_sockaddr_un {
    uint16_t sun_family;
    char     sun_path[108];
};

struct vr_iovec {
    void   *iov_base;
    size_t  iov_len;
};

struct vr_msghdr {
    void         *msg_name;
    socklen_t     msg_namelen;
    struct vr_iovec *msg_iov;
    size_t        msg_iovlen;
    void         *msg_control;
    size_t        msg_controllen;
    int32_t       msg_flags;
};

struct vr_ucred {
    pid_t pid;
    uid_t uid;
    gid_t gid;
};

/* Capabilities v3 */
struct vr_cap_header {
    uint32_t version;
    int32_t  pid;
};
struct vr_cap_data {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};

/* ELF64 */
#define EI_NIDENT 16
#define ELFMAG0   0x7f
#define ELFMAG1   'E'
#define ELFMAG2   'L'
#define ELFMAG3   'F'
#define ELFCLASS64 2
#define ELFDATA2LSB 1
#define ET_EXEC   2
#define ET_DYN    3
#define EM_AARCH64 183

#define PT_NULL         0
#define PT_LOAD         1
#define PT_DYNAMIC      2
#define PT_INTERP       3
#define PT_NOTE         4
#define PT_PHDR         6
#define PT_GNU_STACK    0x6474e551U

#define PF_X 0x1
#define PF_W 0x2
#define PF_R 0x4

#define AT_NULL         0
#define AT_PHDR         3
#define AT_PHENT        4
#define AT_PHNUM        5
#define AT_PAGESZ       6
#define AT_BASE         7
#define AT_FLAGS        8
#define AT_ENTRY        9
#define AT_UID          11
#define AT_EUID         12
#define AT_GID          13
#define AT_EGID         14
#define AT_SECURE       23
#define AT_RANDOM       25
#define AT_EXECFN       31

typedef struct {
    uint8_t  e_ident[EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} vr_elf64_ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} vr_elf64_phdr;

/* rlimit / wait */
#define RLIMIT_NOFILE 7
struct vr_rlimit {
    uint64_t rlim_cur;
    uint64_t rlim_max;
};

#define WNOHANG 1
#define __WALL  0x40000000

struct vr_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};
#define CLOCK_REALTIME  0
#define CLOCK_MONOTONIC 1

#endif /* VR_TYPES_H */
