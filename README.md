# vroot

[English](#english) · [简体中文](#简体中文)

---

<a id="english"></a>

## English

`vroot` is a freestanding, `ptrace`-free rootfs runtime for Android and Custom Termux (`AArch64` Linux). It runs standard `AArch64` Linux containers (such as Debian 13 `trixie` or `proot-distro` backups) inside unprivileged app sandboxes without external tracer processes, eliminating the cross-process context-switch overhead of `ptrace(PTRACE_SYSCALL)`.

### 1. Background & Design Trade-offs

#### 1.1 Why `proot` Is Slow on Android
`proot` intercepts syscalls from an external tracer process via `ptrace(PTRACE_SYSCALL)`: every trapped syscall stops the tracee twice (entry and exit), schedules the tracer, and copies path/register arguments via `PTRACE_PEEKDATA`/`POKEDATA`. On an Android 16 device under Termux `proot`, a single `getuid` (`-0`) takes `50–79 µs`, `stat`/`lstat` takes `86–124 µs`, and `open+close` takes `95–180 µs`, slowing down metadata-heavy workloads such as `git status`, `ripgrep`, Python startup, C/Go builds, and archive extraction.

#### 1.2 In-Process `SECCOMP_RET_TRAP` + Native Kernel `execve`
Some `ptrace`-free approaches emulate `execve` entirely in user space to cope with `MNT_NOEXEC` mounts, which forces the runtime to simulate multi-threaded `de_thread` teardown, intercept `ppoll`/`epoll_pwait` globally, and copy shared libraries into anonymous memory—losing `CLONE_VFORK` semantics, page-cache sharing, and `/proc/<pid>/cmdline` updates.

On Custom Termux (`targetSdk=28`), binaries execute directly from app data directories; on modern Android (`targetSdk=29..36`, standard `untrusted_app` SELinux domain, as in [vroot-app](https://github.com/qwerty123yucy/vroot-app)), packaging `vroot` as `libvroot.so` inside the APK's `nativeLibraryDir` (`apk_data_file`) provides legal kernel `execve()` (`execute_no_trans`), while guest ELF executables and glibc shared libraries inside `app_data_file` are loaded in user space via `mmap(PROT_READ | PROT_EXEC, MAP_PRIVATE)` (with automatic fallback to anonymous `execmem` if file `PROT_EXEC` is restricted). This keeps `vroot` focused on a minimal, zero-code-modification design:

1. **Single Non-Stacking Balanced-BST Seccomp-BPF ([seccomp.c](src/seccomp.c))**  
   Installed once at container entry and inherited across `fork`/`clone`/`execve` with filter depth fixed at `1`:
   - Syscalls issued from `[__vr_gate_start, __vr_gate_end)` pass straight through;
   - Query-only `rt_sigaction` (`signum != SIGSYS && act == NULL`), query-only `rt_sigprocmask` (`set == NULL`), and routine `prctl` calls are allowed directly via BPF argument predicates;
   - `read`, `write`, `pread64`, `futex`, `epoll_pwait`, `mmap`, `mprotect`, `close`, and default `-0` `fstat(fd)` execute directly in the kernel;
   - ~50 path, process, socket, and virtual-credential syscalls dispatch in `O(log N)` to the in-process `SECCOMP_RET_TRAP` (`SIGSYS`) handler.

2. **Native Kernel `execve` with Anonymous `memfd` Handoff ([elf.c](src/elf.c))**  
   On `execve`/`execveat`, `vr_prepare_and_exec` performs guest path translation, `#!` shebang expansion, and ELF64 / `PT_INTERP` header validation without mutating guest stack/heap memory or virtual credentials (safe inside `vfork` / `CLONE_VM` children). Once validated, it writes configuration and virtual credentials to an anonymous `memfd` and invokes native kernel `execve` on `vroot` itself. Multi-threaded `de_thread`, `CLONE_VFORK` parent wakeup, `FD_CLOEXEC`, signal disposition reset, and `/proc/<pid>/cmdline` are handled natively by Linux, after which `vroot` maps the guest `ET_EXEC` / `ET_DYN` segments and patches stack `auxv`.

3. **Zero Code Modification & Why `.text` Hot-Patching Is Deferred**  
   By default, guest executables and shared libraries remain clean read-only file mappings (`Private_Dirty = 0`).  
   On top of this architecture, **pure user-space syscall fast dispatch can be implemented by modifying guest `.text` segments** (for example, once a call site crosses a `SIGSYS` hit threshold, writing to `/proc/self/mem` and synchronizing `CTR_EL0` caches to replace `svc #0` in place with a `b <trampoline>` within `±128 MiB`, skipping kernel signal frame delivery and `rt_sigreturn`; prototype measurements lowered `getuid` to `0.03 µs`, `fstatat` to `0.69 µs`, and halved concurrent Go directory-walk latency), **but mainline `vroot` intentionally omits `.text` patching for four reasons**:
   - **Breaks read-only page sharing and adds sensitive permission dependencies**: Copy-on-write dirties modified code pages (`Private_Dirty > 0`), losing cross-process page-cache sharing and clean-page eviction under memory pressure while requiring anonymous `PROT_EXEC` (`execmem`) trampolines and `/proc/self/mem` writes;
   - **Interferes with guest code-integrity checks**: Binaries, runtimes, or unwinders that verify `.text` hashes or executable mapping flags can fail when instructions are rewritten;
   - **Modest end-to-end gain on common workloads**: Across `ripgrep`, Python startup, archive extraction, and GCC builds, trampoline allocation, `/proc/self/mem` writes, and I-cache synchronization offset hot-path savings (GCC compilation was only ~`4%` faster in prototype tests, and short-lived processes were slightly slower than pure `SIGSYS`);
   - **Extra small-stack and `vfork` concurrency complexity**: Unlike `SIGSYS` with kernel `SA_ONSTACK`, user-space trampolines cannot automatically switch stacks on entry, requiring dedicated stack-switching pools and cross-process patch mutexes for Go `//go:nosplit` tiny stacks (`128 B`) and `vfork` children sharing parent memory.

### 2. Key Structural Invariants

- **Freestanding Static Image & Register Isolation ([Makefile](Makefile), [vroot.ld](scripts/vroot.ld))**: Built with `-nostdlib -ffreestanding -mgeneral-regs-only -ffixed-x18 -ffixed-x28`, linked at fixed base `0x3000000000` (clear of low `ET_EXEC` and PIE regions), and aligned for 4 KB / 16 KB / 64 KB pages:
  - Zero FP/SIMD instructions (`v0–v31` untouched);
  - Never touches `x18` (Android platform / ShadowCallStack register) or `x28` (Go `AArch64` `g` register), keeping Go async preemption (`SIGURG`) safe even mid-dispatch;
  - Enforces `-Werror=frame-larger-than=2048` with `SA_ONSTACK` and a 32-slot lock-free `vr_arena` scratch pool (falling back to anonymous `mmap` on overflow).
- **Exact `pthread` / `fork` / `vfork` Discrimination ([trap.c](src/trap.c))**: Uses a single `MADV_DONTFORK` sentinel page probed via side-effect-free `msync(..., MS_ASYNC)` so `vfork` children store credential changes in per-PID slots without clobbering parent memory.
- **Signal Mask Invariant, Reentrancy & `siglongjmp` Safety ([seccomp.c](src/seccomp.c), [trap.c](src/trap.c))**: Strips `SIGSYS` from `uc_sigmask` in `rt_sigprocmask` and from every non-null `act->sa_mask` in `rt_sigaction` so nested traps inside guest signal handlers never trigger `force_sig_seccomp` termination; releases `vr_arena` slots prior to blocking `openat`/socket syscalls; returns `ENOSYS` on `clone3` so libc falls back to `clone` without `CLONE_CLEAR_SIGHAND` clearing `SIGSYS`.
- **Container Ecosystem Compatibility**:
  - **Two-stage `.l2s` hardlinks ([l2s.c](src/l2s.c))**: Reads and writes `proot-distro` `<link> -> .l2s.<stem> -> .l2s.<stem>.<NNNN>` chains with `st_nlink` restoration and `O_NOFOLLOW` safe-open handling;
  - **Long-path `AF_UNIX` ([trap.c](src/trap.c))**: Routes host paths exceeding the 108-byte `sun_path` limit through `O_PATH` `/proc/self/fd/<dfd>/<leaf>` and detranslates returned addresses;
  - **Android `/proc`, `NETLINK_ROUTE` & Zygote `accept4` fallbacks ([procfs.c](src/procfs.c), [netlink.c](src/netlink.c), [trap.c](src/trap.c))**: Synthesizes restricted `/proc` nodes via `memfd`, emulates loopback `NETLINK_ROUTE` when denied by SELinux (for Node.js `os.networkInterfaces()` and Go `net.Interfaces()`), and remaps `__NR_accept (202)` to Zygote-allowed `__NR_accept4 (242)`.

### 3. Build & Benchmark Summary

```bash
make            # Build freestanding static binary build/vroot
./build/vroot --probe
make test       # Verify binary invariants (plus full torture & benchmark suite if avf is reachable)
```

| Syscall / Workload (warmed) | Native (`avf`) | `vroot` (`-0 -l`) | Host Termux `proot` (`-0 -l`) |
| :--- | ---: | ---: | ---: |
| `getuid()` (`-0` fake root) | `0.16 µs` | **`1.09 µs`** | `50.33 µs` |
| `fstat(fd)` (`-0` default) | `0.19 µs` | **`0.35 µs`** | `60.66 µs` |
| `fstatat(dirfd, leaf, NOFOLLOW)` | `0.40 µs` | **`1.85 µs`** | `110.05 µs` |
| `openat + close(/etc/passwd)` | `1.20 µs` | **`4.05 µs`** | `95.18 µs` |
| `git status` (1,000-file repo ×5) | `91.9 ms` | **`169.2 ms`** | `647.2 ms` |
| Python startup + 1,000-file `os.walk` | `48.5 ms` | **`74.3 ms`** | `486.6 ms` |
| GCC `-O2` compile & link (9 C units) | `406.8 ms` | **`720.8 ms`** | `2162.8 ms` |
| `tar -xf` (500 files w/ 250 hardlink pairs) | `12.6 ms` | **`37.0 ms`** | `401.2 ms` |

### 4. Operating Boundaries

1. **Host execution boundary**: Under `targetSdk >= 29` (`untrusted_app`), `vroot` must reside in APK `nativeLibraryDir` (`apk_data_file`); guest ELF mappings default to file-backed `PROT_EXEC` and automatically fall back to anonymous `execmem` if file `PROT_EXEC` is denied (`VROOT_FORCE_ANON_EXEC=1` forces fallback).
2. **Not a security sandbox**: Like `proot`, `vroot` provides filesystem relocation and fake-root compatibility inside a shared address space; do not use it to isolate untrusted hostile binaries.
3. **`-0` vs. `--strict-id0`**: `-0` lets `fstat(fd)` run directly in the kernel; use `--strict-id0` when running `dpkg`/`apt` tools that check `st_uid == 0` on open descriptors.
4. **Do not nest inside `proot`**: Run `vroot` directly from native Termux or standalone [vroot-app](https://github.com/qwerty123yucy/vroot-app), as an outer `proot` tracer intercepts `SIGSYS`.
5. **Reserved runtime ABI boundaries**: Guest processes cannot stack their own `seccomp` filters (`seccomp()` returns `ENOSYS`; `PR_GET_SECCOMP` / `PR_GET_NO_NEW_PRIVS` report `0` and `PR_SET_SECCOMP` returns `EACCES`), `SIGSYS` is reserved for the dispatcher (non-`SYS_SECCOMP` `SIGSYS` signals are not forwarded to guest handlers), and `openat2()` with non-zero `RESOLVE_*` confinement flags explicitly returns `ENOSYS` rather than silently ignoring them.

---

<a id="简体中文"></a>

## 简体中文

`vroot` 是面向 Android 与定制版 Termux（`AArch64` Linux）设计的无 `ptrace` 独立根文件系统运行时，用于在非特权应用沙盒内直接运行标准 `AArch64` Linux 容器（如 Debian 13 `trixie` 或现有 `proot-distro` 容器），消除传统 `proot` 在系统调用拦截与文件元数据 I/O 上的跨进程调度开销。

### 1. 背景与设计取舍

#### 1.1 `proot` 的性能瓶颈来源
`proot` 依赖外部 tracer 进程通过 `ptrace(PTRACE_SYSCALL)` 拦截系统调用：被追踪线程每次进入和退出受控系统调用都会暂停并唤醒 tracer 进程，单次调用伴随 4 次跨进程上下文切换及 `PTRACE_PEEKDATA`/`POKEDATA` 远程内存读写。在本机 Android 16 Termux `proot` 实测中，单次 `getuid`（`-0`）耗时约 `50–79 µs`，`stat` / `lstat` 耗时约 `86–124 µs`，`open+close` 耗时约 `95–180 µs`，导致 `git status`、`rg`、Python 包导入、C/Go 编译与压缩包解压明显受阻。

#### 1.2 为何采用纯进程内 `SECCOMP_RET_TRAP` + 真实内核 `execve`
部分开源无 `ptrace` 方案假设宿主目录带有 `MNT_NOEXEC`，进而在用户态完全模拟 `execve`：这迫使运行时手工模拟多线程 `de_thread`（向同组线程广播信号自毁）、全局拦截 `ppoll`/`epoll_pwait`、把动态库复制到匿名内存，难以低成本保持 `vfork`、文件页缓存共享与 `/proc/<pid>/cmdline` 的原生内核语义。

Custom Termux（`targetSdk=28`）可直接从应用数据目录执行二进制；而在标准现代 Android（`targetSdk=29..36`，`untrusted_app` 域，如 [vroot-app](https://github.com/qwerty123yucy/vroot-app)）下，将 `vroot` 本体作为 `libvroot.so` 置于 APK `nativeLibraryDir`（`apk_data_file`）即可合法执行真实内核 `execve()`，客户机 ELF 与动态库则通过 `app_data_file` 上的 `mmap(PROT_READ | PROT_EXEC, MAP_PRIVATE)`（及可选匿名 `execmem` 自动回退）加载。基于这一前提，`vroot` 将职责收敛到无代码修改的最小闭环：

1. **单一非堆叠平衡二叉树 Seccomp-BPF（[seccomp.c](src/seccomp.c)）**  
   容器入口一次性安装，后续子进程直接继承，过滤器栈深度恒为 `1`：
   - `[__vr_gate_start, __vr_gate_end)` 地址区间内的内部重发系统调用直接放行；
   - 对只读查询型 `rt_sigaction`（`signum != SIGSYS && act == NULL`）、只读查询型 `rt_sigprocmask`（`set == NULL`）与常规 `prctl` 做 BPF 参数谓词直接放行；
   - `read`、`write`、`pread64`、`futex`、`epoll_pwait`、`mmap`、`mprotect`、`close` 以及默认 `-0` 模式下的 `fstat(fd)` 全部由内核直接执行；
   - 约 50 个路径、进程、套接字与虚拟身份相关系统调用按平衡二叉树（`O(log N)`）分发至进程内 `SECCOMP_RET_TRAP`（`SIGSYS`）处理器。

2. **真实内核 `execve` 与匿名 `memfd` 交接（[elf.c](src/elf.c)）**  
   Guest 调用 `execve`/`execveat` 时，`vr_prepare_and_exec` 在不改动客户机栈/堆内存与虚拟凭据的前提下完成路径翻译、`#!` 脚本链展开以及目标 ELF 与 `PT_INTERP`（如 `/lib/ld-linux-aarch64.so.1`）头部校验；校验通过后将配置与虚拟凭据写入匿名 `memfd`，对 `vroot` 自身发起真实内核 `execve`。多线程 `de_thread` 清理、`CLONE_VFORK` 父进程唤醒、`FD_CLOEXEC` 关闭、信号处理器与定时器重置、`/proc/<pid>/cmdline` 更新由 Linux 内核原生完成；新映像启动后直接通过文件映射加载 `ET_EXEC` / `ET_DYN` 段并修补栈上 `auxv`。

3. **零代码改写与关于修改 `.text` 热补丁的取舍**  
   默认文件映射路径下，运行时不扫描、不修补客户机 `.text` 指令，客户机可执行文件与动态库保持原始只读文件映射（`Private_Dirty = 0`）。  
   在现有架构上，**可以通过修改客户机 `.text` 代码段的方式实现纯用户态系统调用快速分发**（例如对累计触发 `SIGSYS` 达到阈值的热调用点，通过 `/proc/self/mem` 与 ARMv8-A `CTR_EL0` 缓存维护指令将 `svc #0` 原地替换为跳向 `±128 MiB` 跳板页的 `b <trampoline>`，省去内核信号帧投递与 `rt_sigreturn` 往返；前期实测可将单次 `getuid` 降至 `0.03 µs`、`fstatat` 降至 `0.69 µs`，高并发 Go 元数据遍历耗时缩短约一半），**但当前主线暂不采用该机制，原因是**：
   - **破坏只读代码页共享并增加敏感机制依赖**：原地改写 `.text` 会触发写时复制产生进程私有脏页（`Private_Dirty > 0`），失去多进程间的内核页缓存共享与内存承压时的干净页直接丢弃能力，同时强依赖匿名 `PROT_EXEC`（`execmem`）跳板页分配与 `/proc/self/mem` 写入权限；
   - **干扰客户端自身的代码段完整性校验**：部分带自检逻辑的二进制、运行时或栈回溯器会校验 `.text` 段哈希或可执行映射属性，改写指令流可能引发校验报错；
   - **常规工作负载的端到端综合收益有限**：在 `ripgrep`、Python 启动、归档解压与 GCC 编译等常见负载中，跳板页分配、`/proc/self/mem` 写入与指令缓存同步的初始化开销会抵消热路径节省（前期原型实测 GCC 编译仅快约 `4%`，短生命周期进程反而略慢于纯 `SIGSYS`）；
   - **引入额外的小栈与 `vfork` 并发复杂度**：用户态跳板无法像 `SIGSYS` 那样由内核经 `SA_ONSTACK` 自动切入信号栈，面对 Go `//go:nosplit` 极小栈（`128 B`）与共享父进程地址空间的 `vfork` 子进程时，需要额外维护专用栈切换池与跨进程改写互斥。

### 2. 关键结构不变量与并发边界

- **独立静态映像与寄存器隔离（[Makefile](Makefile)、[vroot.ld](scripts/vroot.ld)）**：采用 `-nostdlib -ffreestanding -mgeneral-regs-only -ffixed-x18 -ffixed-x28` 编译，固定链接在 `0x3000000000`（避开低地址 `ET_EXEC` 与 PIE 映射区），段对齐满足 4 KB / 16 KB / 64 KB 页大小：
  - 二进制内不含任何浮点/SIMD 指令，无需保存/恢复 `v0–v31`；
  - 全程不触碰 `x18`（Android 平台/ShadowCallStack 保留寄存器）与 `x28`（Go AArch64 `g` 寄存器），即使在系统调用分发中途收到 Go 异步抢占信号 `SIGURG` 也不会破坏 Go 运行时上下文；
  - 编译期强制 `-Werror=frame-larger-than=2048`，`SIGSYS` 处理器启用 `SA_ONSTACK`，路径工作缓冲区统一从 32 槽无锁原子暂存池 `vr_arena`（超额自动回退匿名 `mmap`）分配，适配 Go `g0` `sigaltstack` 与 glibc `posix_spawn` `vfork` 小栈。
- **`pthread` / `fork` / `vfork` 精确判别（[trap.c](src/trap.c)）**：利用一页 `MADV_DONTFORK` 哨兵页配合无副作用的 `msync(..., MS_ASYNC)`，使共享父进程地址空间的 `vfork` 子进程将凭据变更写入按 PID 隔离的独立槽位，不污染父进程状态。
- **信号掩码不变量、重入与 `siglongjmp` 安全性（[seccomp.c](src/seccomp.c)、[trap.c](src/trap.c)）**：在容器入口、`rt_sigprocmask`（对 `uc_sigmask` 原地更新）及所有带非空 `act` 的 `rt_sigaction` 中统一剥离 `SIGSYS` 屏蔽位，保证异步信号处理器执行期间 `SIGSYS` 始终未阻塞；阻塞型 `openat` 与套接字调用在进入内核前先行释放 `vr_arena` 槽位；对 `clone3` 返回 `ENOSYS` 使 libc 回退至 `clone`，避免 `CLONE_CLEAR_SIGHAND` 清空 `SIGSYS` 处理器。
- **既有容器生态兼容**：
  - **两级 `.l2s` 硬链接（[l2s.c](src/l2s.c)）**：直接读写 `proot-distro` 现有的 `<link> -> .l2s.<stem> -> .l2s.<stem>.<NNNN>` 结构，支持 `st_nlink` 还原与 `O_NOFOLLOW` 安全打开；
  - **超长路径 `AF_UNIX`（[trap.c](src/trap.c)）**：宿主机翻译路径超过 `sun_path` 108 字节上限时，自动经 `/proc/self/fd/<dfd>/<leaf>` 绑定/连接并在查询接口中还原客户机路径；
  - **Android `/proc`、`NETLINK_ROUTE` 与 Zygote `accept4` 兜底（[procfs.c](src/procfs.c)、[netlink.c](src/netlink.c)、[trap.c](src/trap.c)）**：按需通过 `memfd` 合成受限 `/proc` 节点，在 SELinux 拒绝 `NETLINK_ROUTE` 时回退至本地 `socketpair` 合成 `lo` 接口信息，并将 `__NR_accept (202)` 转译为 Android Zygote 允许的 `__NR_accept4 (242)`。

### 3. 目录结构与构建验证

```text
vroot/
├── include/
│   ├── vr_types.h       # 独立内核 ABI 结构体与常量定义
│   ├── vr_syscall.h     # AArch64 门控系统调用内联封装
│   ├── vr_str.h         # 基础内存/字符串/格式化与自旋锁声明
│   └── vroot.h          # 全局配置、进程状态与模块接口
├── src/
│   ├── start.S          # _start、syscall gate、信号恢复器与客户机入口跳转
│   ├── rt.c             # 独立运行时与无锁暂存池 vr_arena
│   ├── seccomp.c        # 平衡二叉树 Seccomp-BPF 生成器
│   ├── elf.c            # 文件映射 ELF64 加载器、#! 解析与 memfd execve 交接
│   ├── vfs.c            # 路径翻译、无锁 seqlock 目录缓存与 DAC_OVERRIDE 重试
│   ├── l2s.c            # proot-distro 兼容两级 .l2s 硬链接模拟
│   ├── procfs.c         # /proc 符号链接虚拟化与受限节点 memfd 合成
│   ├── netlink.c        # Android SELinux 受限环境下的 NETLINK_ROUTE 回退
│   ├── trap.c           # SIGSYS (SECCOMP_RET_TRAP) 系统调用分发器
│   └── main.c           # CLI 解析、--probe 自检与 --kill-on-exit 子收割器
├── scripts/
│   ├── vroot.ld         # 固定基址 0x3000000000 静态链接脚本
│   ├── vroot-debian     # Termux Debian 隔离启动脚本
│   └── install-termux.sh# 安装二进制与启动脚本至原生 Termux $PREFIX/bin
└── tests/
    ├── guest_torture.c  # 并发、信号、vfork、.l2s、长路径套接字与代码页纯净度压测
    └── run_tests.sh     # 静态不变量检查、隔离容器压测与真实工作负载基准脚本
```

### 4. 常用命令行参数与适用边界

| 参数 | 说明 |
| :--- | :--- |
| `-r, --rootfs=<path>` | 指定客户机根文件系统目录 |
| `-b, --bind=<src[:dst[:ro]]>` | 将宿主机 `<src>` 绑定到客户机 `<dst>` |
| `-w, --cwd=<dir>` | 初始客户机工作目录（默认 `/`） |
| `-0, --root` | 伪装 `uid=0, gid=0`（默认快速模式，不拦截 `fstat(fd)`） |
| `--strict-id0` | 额外拦截 `fstat(fd)` 将宿主属主映射为 `0:0`（供 `dpkg`/`apt` 使用） |
| `-l, --link2symlink` | 启用 `.l2s` 硬链接模拟（兼容 `proot-distro` 已有硬链接） |
| `--clean-env` / `-E KEY=VAL` | 清空继承环境并注入指定客户机环境变量 |
| `--kill-on-exit` | 启动 `PR_SET_CHILD_SUBREAPER` 轻量守护父进程，会话退出时清理残留后台子孙进程 |
| `--probe` | 检测宿主机内核与 `memfd_create` / `execmem` 能力并退出 |

1. **宿主执行权限边界**：在 `targetSdk >= 29`（`untrusted_app`）宿主中，`vroot` 二进制须位于 APK `nativeLibraryDir`（`apk_data_file`）；客户机根文件系统默认使用文件映射 `PROT_EXEC`，若宿主限制文件 `PROT_EXEC` 则自动回退至匿名 `execmem` 映射（亦可设 `VROOT_FORCE_ANON_EXEC=1` 显式启用）。
2. **安全边界定位**：与 `proot` 相同，`vroot` 用于非特权开发环境下的文件系统路径重定位与伪 root 兼容，**不是安全隔离沙箱**，不应用于隔离不可信恶意二进制。
3. **不支持嵌套于 `proot` 内部运行**：`proot` 的 `ptrace` 追踪器会截留 `SIGSYS` 信号，请在原生 Termux 或独立 [vroot-app](https://github.com/qwerty123yucy/vroot-app) 中运行。
4. **运行时保留的 ABI 边界**：客户机无法再叠加自身的 `seccomp` 过滤器（`seccomp()` 返回 `ENOSYS`，`PR_GET_SECCOMP` / `PR_GET_NO_NEW_PRIVS` 报告 `0`，`PR_SET_SECCOMP` 返回 `EACCES`）；`SIGSYS` 信号由分发器保留（非 `SYS_SECCOMP` 来源的 `SIGSYS` 不转发至客户机处理器）；带非零 `RESOLVE_*` 路径约束标志的 `openat2()` 明确返回 `ENOSYS`，不会静默忽略约束。

### 5. 许可证 / License

[MIT License](LICENSE)
