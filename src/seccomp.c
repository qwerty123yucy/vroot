/* src/seccomp.c — Balanced-BST Seccomp-BPF filter.
 *
 * Installed ONCE at container entry and inherited across every fork/clone/execve
 * without stacking:
 *   1. Kill non-AArch64 ABIs.
 *   2. Allow any syscall whose instruction pointer lies in [__vr_gate_start, __vr_gate_end).
 *   3. Argument-predicated fast allow for query-only rt_sigaction, query-only
 *      rt_sigprocmask, hot prctl ops (e.g. PR_SET_VMA_ANON_NAME), and socket /
 *      accept4 / recvfrom / utimensat / getsockopt calls vroot does not rewrite.
 *   4. O(log N) binary search tree over ENOSYS & SECCOMP_RET_TRAP syscall numbers.
 *   5. Allow all remaining syscalls (read, write, futex, epoll, mmap, clone, ...).
 */
#include "vroot.h"

static const int k_enosys_nrs[] = {
    __NR_clone3, /* Force clone() fallback so CLONE_CLEAR_SIGHAND never wipes SIGSYS */
    __NR_io_uring_setup,
    __NR_io_uring_enter,
    __NR_io_uring_register,
    __NR_mount,
    __NR_umount2,
    __NR_pivot_root,
    __NR_mount_setattr,
    __NR_open_tree,
    __NR_open_tree_attr,
    __NR_move_mount,
    __NR_fsopen,
    __NR_fsconfig,
    __NR_fsmount,
    __NR_fspick,
    __NR_open_by_handle_at,
    __NR_fanotify_mark,
    __NR_statmount,
    __NR_listmount,
    __NR_acct,
    __NR_quotactl,
    __NR_quotactl_fd,
    __NR_swapon,
    __NR_swapoff,
    __NR_seccomp,
    __NR_mq_open,
    __NR_mq_unlink,
};

static const int k_base_trap_nrs[] = {
    /* Path-bearing syscalls */
    __NR_setxattr,
    __NR_lsetxattr,
    __NR_getxattr,
    __NR_lgetxattr,
    __NR_listxattr,
    __NR_llistxattr,
    __NR_removexattr,
    __NR_lremovexattr,
    __NR_setxattrat,
    __NR_getxattrat,
    __NR_listxattrat,
    __NR_removexattrat,
    __NR_getcwd,
    __NR_inotify_add_watch,
    __NR_mknodat,
    __NR_mkdirat,
    __NR_unlinkat,
    __NR_symlinkat,
    __NR_linkat,
    __NR_renameat,
    __NR_renameat2,
    __NR_statfs,
    __NR_truncate,
    __NR_faccessat,
    __NR_faccessat2,
    __NR_chdir,
    __NR_chroot,
    __NR_fchmodat,
    __NR_fchmodat2,
    __NR_fchownat,
    __NR_openat,
    __NR_openat2,
    __NR_readlinkat,
    __NR_newfstatat,
    __NR_statx,
    __NR_name_to_handle_at,
    /* Execution & process */
    __NR_execve,
    __NR_execveat,
    __NR_uname,
    /* Sockets (AF_UNIX sun_path & fake NETLINK_ROUTE fds); socket, accept4 and
     * recvfrom are argument-filtered in vr_install_seccomp. */
    __NR_bind,
    __NR_connect,
    __NR_accept,
    __NR_getsockname,
    __NR_getpeername,
    __NR_sendto,
    __NR_sendmsg,
    __NR_recvmsg,
};

static const int k_id_trap_nrs[] = {
    __NR_getuid,
    __NR_geteuid,
    __NR_getgid,
    __NR_getegid,
    __NR_getresuid,
    __NR_getresgid,
    __NR_getgroups,
    __NR_setuid,
    __NR_setgid,
    __NR_setreuid,
    __NR_setregid,
    __NR_setresuid,
    __NR_setresgid,
    __NR_setfsuid,
    __NR_setfsgid,
    __NR_setgroups,
    __NR_capget,
    __NR_capset,
    __NR_fchown,
    __NR_fchmod,
};

bool vr_nr_is_enosys(long nr) {
    for (size_t i = 0; i < sizeof(k_enosys_nrs) / sizeof(k_enosys_nrs[0]); i++) {
        if (k_enosys_nrs[i] == nr)
            return true;
    }
    return false;
}

struct bpf_entry {
    uint32_t nr;
    uint32_t ret_action;
};

/* Recursively measure & emit BST over sorted entries[lo..hi) */
static int bst_size(int lo, int hi) {
    if (lo >= hi)
        return 0;
    if (hi - lo == 1)
        return 1; /* JEQ nr -> ret_action, else jump to allow_idx */
    int mid = lo + (hi - lo) / 2;
    return 2 + bst_size(lo, mid) + bst_size(mid + 1, hi); /* JEQ + JGE + left + right */
}

static void bst_emit(struct vr_sock_filter *prog, int *idx,
                     const struct bpf_entry *entries, int lo, int hi,
                     int trap_idx, int enosys_idx, int allow_idx) {
    if (lo >= hi)
        return;
    if (hi - lo == 1) {
        int pos = (*idx)++;
        int target = (entries[lo].ret_action == SECCOMP_RET_TRAP) ? trap_idx : enosys_idx;
        prog[pos] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, entries[lo].nr,
                                (uint8_t)(target - pos - 1),
                                (uint8_t)(allow_idx - pos - 1));
        return;
    }

    int mid = lo + (hi - lo) / 2;
    int left_sz = bst_size(lo, mid);

    int jeq_pos = (*idx)++;
    int jge_pos = (*idx)++;
    int target = (entries[mid].ret_action == SECCOMP_RET_TRAP) ? trap_idx : enosys_idx;

    prog[jeq_pos] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, entries[mid].nr,
                                (uint8_t)(target - jeq_pos - 1), 0);

    /* If nr >= entries[mid].nr (and != entries[mid].nr), jump past left subtree to right subtree */
    int right_rel = left_sz;
    int right_empty_rel = allow_idx - jge_pos - 1;
    prog[jge_pos] = VR_BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, entries[mid].nr,
                                (uint8_t)((mid + 1 < hi) ? right_rel : right_empty_rel),
                                (uint8_t)((lo < mid) ? 0 : right_empty_rel));

    bst_emit(prog, idx, entries, lo, mid, trap_idx, enosys_idx, allow_idx);
    bst_emit(prog, idx, entries, mid + 1, hi, trap_idx, enosys_idx, allow_idx);
}

static uint32_t arg_offset(unsigned int argi) {
    return (uint32_t)(offsetof(struct vr_seccomp_data, args) + argi * sizeof(uint64_t));
}

/* nr traps only when the 64-bit args[argi] is non-zero (an optional pointer). */
static void emit_trap_if_arg_set(struct vr_sock_filter *prog, int *idx,
                                 uint32_t nr, unsigned int argi) {
    uint32_t off = arg_offset(argi);
    prog[(*idx)++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 6);
    prog[(*idx)++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, off);
    prog[(*idx)++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3);
    prog[(*idx)++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, off + 4);
    prog[(*idx)++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1);
    prog[(*idx)++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    prog[(*idx)++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
}

/* nr traps only when the int-typed args[argi] equals val; the kernel ignores the upper word. */
static void emit_trap_if_arg_eq(struct vr_sock_filter *prog, int *idx,
                                uint32_t nr, unsigned int argi, uint32_t val) {
    prog[(*idx)++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 4);
    prog[(*idx)++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_offset(argi));
    prog[(*idx)++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, val, 1, 0);
    prog[(*idx)++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    prog[(*idx)++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
}

int vr_install_seccomp(void) {
    static struct bpf_entry entries[128];
    static struct vr_sock_filter prog[512];
    int n = 0;

    for (size_t i = 0; i < sizeof(k_enosys_nrs) / sizeof(k_enosys_nrs[0]); i++)
        entries[n++] = (struct bpf_entry){ (uint32_t)k_enosys_nrs[i], SECCOMP_RET_ERRNO | ENOSYS };

    for (size_t i = 0; i < sizeof(k_base_trap_nrs) / sizeof(k_base_trap_nrs[0]); i++)
        entries[n++] = (struct bpf_entry){ (uint32_t)k_base_trap_nrs[i], SECCOMP_RET_TRAP };

    if (g_cfg.id_mode != VR_ID_NONE) {
        for (size_t i = 0; i < sizeof(k_id_trap_nrs) / sizeof(k_id_trap_nrs[0]); i++)
            entries[n++] = (struct bpf_entry){ (uint32_t)k_id_trap_nrs[i], SECCOMP_RET_TRAP };
        if (g_cfg.id_mode == VR_ID_STRICT)
            entries[n++] = (struct bpf_entry){ __NR_fstat, SECCOMP_RET_TRAP };
    }

    /* Insertion sort + deduplicate */
    for (int i = 1; i < n; i++) {
        struct bpf_entry key = entries[i];
        int j = i - 1;
        while (j >= 0 && entries[j].nr > key.nr) {
            entries[j + 1] = entries[j];
            j--;
        }
        entries[j + 1] = key;
    }
    int uniq = 0;
    for (int i = 0; i < n; i++) {
        if (uniq == 0 || entries[i].nr != entries[uniq - 1].nr)
            entries[uniq++] = entries[i];
    }
    n = uniq;

    int idx = 0;

    uintptr_t gate_lo = (uintptr_t)__vr_gate_start;
    uintptr_t gate_hi = (uintptr_t)__vr_gate_end;
    uint32_t  ip_upper = (uint32_t)(gate_lo >> 32);

    /* 1. Verify AUDIT_ARCH_AARCH64 (offset 4) */
    prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct vr_seccomp_data, arch));
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0);
    prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

    /* 2. Allow gate [__vr_gate_start, __vr_gate_end) */
    prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct vr_seccomp_data, instruction_pointer) + 4);
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ip_upper, 0, 4);
    prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct vr_seccomp_data, instruction_pointer));
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (uint32_t)gate_lo, 0, 2);
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (uint32_t)gate_hi, 1, 0);
    prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    /* 3. Load syscall nr (offset 0) */
    prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct vr_seccomp_data, nr));

    /* 3a. rt_sigaction(signum, act, oact, sz): trap when signum == SIGSYS OR
     * act != NULL (so vroot strips SIGSYS from every handler's sa_mask!). */
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigaction, 0, 8);
    prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct vr_seccomp_data, args[0]));
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SIGSYS, 5, 0);
    prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct vr_seccomp_data, args[1]));
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3);
    prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct vr_seccomp_data, args[1]) + 4);
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1);
    prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);

    /* 3b. rt_sigprocmask(how, set, oldset, sz): trap ONLY when set != NULL */
    emit_trap_if_arg_set(prog, &idx, __NR_rt_sigprocmask, 1);

    /* 3c. prctl(option, ...): trap ONLY PR_GET_SECCOMP / PR_SET_SECCOMP / PR_GET_NO_NEW_PRIVS */
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0, 6);
    prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct vr_seccomp_data, args[0]));
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_GET_SECCOMP, 3, 0);
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_SECCOMP, 2, 0);
    prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_GET_NO_NEW_PRIVS, 1, 0);
    prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);

    /* 3d. Optional future-Android fallback: if host blocks file-backed PROT_EXEC on
     *     app_data_file, trap ONLY non-anonymous PROT_EXEC mmap() calls (0 overhead otherwise). */
    if (g_cfg.anon_exec_fallback) {
        prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mmap, 0, 6);
        prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct vr_seccomp_data, args[2]));
        prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 2);
        prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct vr_seccomp_data, args[3]));
        prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MAP_ANONYMOUS, 0, 1);
        prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    }

    /* 3e. Trap these only in the argument shapes their handlers rewrite; every other
     *     call is a plain pass-through in trap.c and runs untrapped. */
    emit_trap_if_arg_eq(prog, &idx, __NR_socket, 0, AF_NETLINK);    /* fake NETLINK_ROUTE */
    emit_trap_if_arg_set(prog, &idx, __NR_accept4, 1);              /* peer sockaddr out */
    emit_trap_if_arg_set(prog, &idx, __NR_recvfrom, 4);             /* source sockaddr out */
    emit_trap_if_arg_set(prog, &idx, __NR_utimensat, 1);            /* path (NULL = futimens) */
    if (g_cfg.id_mode != VR_ID_NONE) {
        /* getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ...): peer uid/gid rewrite */
        prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getsockopt, 0, 6);
        prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_offset(1));
        prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SOL_SOCKET, 0, 2);
        prog[idx++] = VR_BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg_offset(2));
        prog[idx++] = VR_BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SO_PEERCRED, 1, 0);
        prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    }

    /* 4. Emit balanced BST + terminal return instructions */
    int tree_len = bst_size(0, n);
    int allow_idx  = idx + tree_len;
    int trap_idx   = allow_idx + 1;
    int enosys_idx = allow_idx + 2;

    if (enosys_idx - idx > 250 || enosys_idx >= 510)
        return -EOVERFLOW;

    bst_emit(prog, &idx, entries, 0, n, trap_idx, enosys_idx, allow_idx);

    prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    prog[idx++] = VR_BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);

    long r = VR_SYS5(__NR_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (r < 0)
        return (int)r;

    struct vr_sock_fprog fprog = {
        .len    = (uint16_t)idx,
        .filter = prog,
    };
    r = VR_SYS3(__NR_prctl, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog);
    return (int)r;
}
