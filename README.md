# vroot

`vroot` 是面向 Android / Custom Termux（AArch64 Linux）设计的无 `ptrace` 根文件系统运行时，用于在非特权环境下直接挂载运行现有 `proot-distro`（如 Debian 13 ARM64）容器，消除传统 `proot` 在系统调用拦截与文件元数据 I/O 上的跨进程调度开销。

---

## 1. 背景与设计取舍

### 1.1 `proot` 的性能瓶颈来源
`proot` 依赖外部 tracer 进程通过 `ptrace(PTRACE_SYSCALL)` 拦截系统调用：被追踪线程每次进入和退出受控系统调用都会暂停并唤醒 tracer 进程，单次调用伴随 4 次跨进程上下文切换及 `PTRACE_PEEKDATA`/`POKEDATA` 远程内存读写。在本机 Android 16 Termux `proot` 实测中，单次 `getuid`（`-0`）耗时约 `50–79 µs`，`stat` / `lstat` 耗时约 `86–124 µs`，`open+close` 耗时约 `95–180 µs`，导致 `git status`、`rg`、Python 包导入、C/Go 编译与压缩包解压明显受阻。

### 1.2 为何采用进程内拦截 + 真实内核 `execve`
部分开源无 `ptrace` 方案假设宿主目录带有 `MNT_NOEXEC`，进而在用户态完全模拟 `execve`。这一前提迫使运行时手工模拟多线程 `de_thread`（向同组线程广播信号自毁）、全局拦截 `ppoll`/`epoll_pwait`、把动态库复制到匿名内存，并难以保持 `vfork`、文件页缓存共享与 `/proc/<pid>/cmdline` 的原生语义，代码规模往往膨胀至数万行。

Custom Termux（`targetSdk=28`）的应用私有目录（`/data/data/com.termux/files`）支持原生内核 `execve()` 与文件映射 `mmap(PROT_EXEC)`。基于这一真实前提，`vroot` 将职责收敛到最小闭环（核心头文件与源码共约 6.4K 行 C + 180 行汇编）：

1. **单一非堆叠平衡二叉树 Seccomp-BPF（[seccomp.c](src/seccomp.c)）**  
   容器入口一次性安装，后续子进程直接继承，过滤器栈深度恒为 `1`：
   - `[__vr_gate_start, __vr_gate_end)` 地址区间内的内部重发系统调用直接放行；
   - 对 `rt_sigaction`（仅 `signum == SIGSYS` 拦截）、`rt_sigprocmask`（仅 `set != NULL` 拦截）与 `prctl` 做 BPF 参数谓词过滤；
   - `read`、`write`、`pread64`、`futex`、`epoll_pwait`、`mmap`、`mprotect`、`close` 以及默认 `-0` 模式下的 `fstat(fd)` 全部由内核直接执行；
   - 约 50 个路径、进程与虚拟身份相关系统调用按平衡二叉树（`O(log N)`）分发至 `SECCOMP_RET_TRAP`。

2. **真实内核 `execve` 与匿名 `memfd` 交接（[elf.c](src/elf.c)）**  
   Guest 调用 `execve`/`execveat` 时，`vr_prepare_and_exec` 在不改动任何共享进程状态的前提下完成客户机路径翻译、`#!` 脚本链展开以及目标 ELF 与 `PT_INTERP`（如 `/lib/ld-linux-aarch64.so.1`）头部校验；校验通过后将配置与虚拟凭据写入匿名 `memfd`，对 `vroot` 自身发起真实内核 `execve`。多线程 `de_thread` 清理、`CLONE_VFORK` 父进程唤醒、`FD_CLOEXEC` 关闭、信号处理器与定时器重置、`/proc/<pid>/cmdline` 更新由 Linux 内核原生完成；新映像启动后直接通过文件映射加载 `ET_EXEC` / `ET_DYN` 段并修补栈上 `auxv`，保留多进程间的动态库页缓存共享。

3. **惰性 ARMv8-A CMODX 热调用点改写（[rewrite.c](src/rewrite.c)、[start.S](src/start.S)）**  
   不做静态 ELF 扫描（避免误改数据表中的 `0xd4000001` 字节）。仅当某个指令地址实际触发 `SIGSYS` 且累计命中达到 8 次时，才在 `±128 MiB` 范围内分配只读可执行跳板槽位，通过 `/proc/self/mem`（`FOLL_FORCE`）与 `CTR_EL0` 缓存维护指令将 `svc #0` 原地替换为无条件跳转 `b <trampoline>`。后续调用完全在用户态普通函数调用内完成（热路径自带 512 位位图快速旁路），省去内核陷入与信号帧开销。

---

## 2. 关键结构不变量与并发边界

- **独立静态映像与寄存器隔离（[Makefile](Makefile)、[vroot.ld](scripts/vroot.ld)）**：采用 `-nostdlib -ffreestanding -mgeneral-regs-only -ffixed-x18 -ffixed-x28` 编译，固定链接在 `0x3000000000`（避开低地址 `ET_EXEC` 与 PIE 映射区），段对齐满足 4 KB / 16 KB / 64 KB 页大小：
  - 二进制内不含任何浮点/SIMD 指令，无需保存/恢复 `v0–v31`；
  - 全程不触碰 `x18`（Android 平台/ShadowCallStack 保留寄存器）与 `x28`（Go AArch64 `g` 寄存器），即使在系统调用分发中途收到 Go 异步抢占信号 `SIGURG` 也不会破坏 Go 运行时上下文；
  - 编译期强制 `-Werror=frame-larger-than=2048`，路径工作缓冲区统一从 32 槽无锁原子暂存池 `vr_arena`（超额自动回退匿名 `mmap`）分配；CMODX 跳板在客户机栈上仅暂存 `48 B`（低于 Go `128 B` `_StackSmall` 下限），进入 C 分发函数前原子切换至独立的 16 KiB 专用栈槽，避免深层 `//go:nosplit` 调用链（如 `forkAndExecInChild1`）越界覆盖紧邻 goroutine 栈。
- **`pthread` / `fork` / `vfork` 精确判别（[trap.c](src/trap.c)）**：利用一页 `MADV_DONTFORK` 哨兵页配合无副作用的 `msync(..., MS_ASYNC)`：
  - `getpid() == init_pid` 为同进程线程；
  - `getpid() != init_pid` 且 `msync == -ENOMEM` 为拥有独立地址空间的 `fork` 子进程（原地提升 `init_pid` 并重设哨兵页）；
  - `getpid() != init_pid` 且 `msync == 0` 为共享父进程地址空间的 `vfork` 子进程（凭据写入独立的按 PID 隔离槽位，且禁止在 `vfork` 子进程中触发 CMODX 代码改写）。
- **信号掩码不变量、重入与 `siglongjmp` 安全性（[seccomp.c](src/seccomp.c)、[trap.c](src/trap.c)）**：在容器入口、`rt_sigprocmask`（含 `SIGSYS` 陷入路径对 `uc_sigmask` 的原地更新）及所有带非空 `act` 的 `rt_sigaction` 中统一剥离 `SIGSYS` 屏蔽位，保证任何异步信号处理器（如 Go `cgoSigtramp -> needm` 或 C/C++ 信号链）执行期间 `SIGSYS` 始终处于未阻塞状态，不会因内核 `force_sig_seccomp` 触发 `SIG_DFL` 终止；阻塞型 `openat`（如命名管道 FIFO）与套接字调用在进入内核阻塞前先行释放 `vr_arena` 槽位，即使信号处理器调用 `siglongjmp` 非局部跳出也不会泄漏暂存槽位；对 `clone3` 返回 `ENOSYS` 使 libc 回退至 `clone`，防止 `CLONE_CLEAR_SIGHAND` 在 `posix_spawn` 子进程中清空 `SIGSYS` 处理器。
- **既有容器生态兼容**：
  - **两级 `.l2s` 硬链接（[l2s.c](src/l2s.c)）**：直接读写 `proot-distro` 现有的 `<link> -> .l2s.<stem> -> .l2s.<stem>.<NNNN>` 结构，支持 `st_nlink` 还原、`O_NOFOLLOW` 安全打开以及跨目录迁移后的旧绝对路径解析；
  - **超长路径 `AF_UNIX`（[trap.c](src/trap.c)）**：宿主机翻译路径超过 `sun_path` 108 字节上限时，自动以 `O_PATH` 打开父目录并通过 `/proc/self/fd/<dfd>/<leaf>` 绑定/连接，同时在 `getsockname`/`accept`/`recvfrom` 中还原客户机路径；
  - **Android `/proc` 与 `NETLINK_ROUTE` 兜底（[procfs.c](src/procfs.c)、[netlink.c](src/netlink.c)）**：按需通过 `memfd` 合成 `/proc/{version,mounts,mountinfo}` 及被 Android SELinux 拒绝的 `/proc/{uptime,loadavg,stat,vmstat}`；当宿主拒绝 `AF_NETLINK` `NETLINK_ROUTE` 绑定时自动回退至本地 `socketpair` 合成 `lo` 接口信息，供 Node.js `os.networkInterfaces()` 与 Go `net.Interfaces()` 正常启动，且基于 `sockfs` `(st_dev, st_ino)` 自动回收已关闭描述符，无需拦截 `close()`。

---

## 3. 目录结构与构建验证

```text
vroot/
├── include/
│   ├── vr_types.h       # 独立内核 ABI 结构体与常量定义
│   ├── vr_syscall.h     # AArch64 门控系统调用内联封装
│   ├── vr_str.h         # 基础内存/字符串/格式化与自旋锁声明
│   └── vroot.h          # 全局配置、进程状态与模块接口
├── src/
│   ├── start.S          # _start、syscall gate、信号恢复器与 CMODX 跳板模板
│   ├── rt.c             # 独立运行时、CTR_EL0 缓存维护与无锁暂存池 vr_arena
│   ├── seccomp.c        # 平衡二叉树 Seccomp-BPF 生成器与拦截位图
│   ├── elf.c            # 文件映射 ELF64 加载器、#! 解析与 memfd execve 交接
│   ├── vfs.c            # 路径翻译、无锁 seqlock 目录缓存与 DAC_OVERRIDE 重试
│   ├── l2s.c            # proot-distro 兼容两级 .l2s 硬链接模拟
│   ├── procfs.c         # /proc 符号链接虚拟化与受限节点 memfd 合成
│   ├── netlink.c        # Android SELinux 受限环境下的 NETLINK_ROUTE 回退
│   ├── rewrite.c        # 8 次命中触发的 ARMv8-A CMODX 在线改写器
│   ├── trap.c           # SIGSYS 与 CMODX 统一系统调用分发器
│   └── main.c           # CLI 解析、--probe 自检与 --kill-on-exit 子收割器
├── scripts/
│   ├── vroot.ld         # 固定基址 0x3000000000 静态链接脚本
│   ├── vroot-debian     # Termux Debian 隔离启动脚本（对标 debian-us）
│   └── install-termux.sh# 一键安装二进制与启动脚本至原生 Termux $PREFIX/bin
└── tests/
    ├── guest_torture.c  # 7 组并发、信号、vfork、.l2s、长路径套接字与异常边界压测
    └── run_tests.sh     # 静态不变量检查、双模式压测与真实工作负载基准脚本
```

构建与运行测试：

```bash
make            # 生成静态无依赖二进制 build/vroot
./build/vroot --probe
make test       # 运行二进制不变量检查；若可连接原生内核主机 avf 则执行完整压测与基准对比
```

---

## 4. 在 Termux / Custom Termux 中部署使用

`build/vroot` 为纯静态 `-nostdlib` AArch64 可执行文件，不依赖 glibc 或 Bionic 动态库，可直接复制到外层原生 Termux 使用（注意不要在已有 `proot` 会话内部嵌套运行 `vroot`，因外层 `proot` 会截留 `SIGSYS` 信号）。

### 4.1 安装到原生 Termux
打开外层原生 Termux 会话，执行：

```bash
bash "$PREFIX/var/lib/proot-distro/containers/debian/rootfs/root/vroot/scripts/install-termux.sh"
```

安装完成后会部署 `$PREFIX/bin/vroot`、`$PREFIX/bin/vroot-debian`（含别名 `debian-vr`），并自动执行 `vroot --probe` 校验宿主机 `execmem`、`/proc/self/mem` 与 `memfd_create` 状态。随后可直接复用现有 Debian 根文件系统启动（行为严格对齐 `debian-us` 的 `--isolated`、Locale 与 `America/Los_Angeles` 时区初始化，可与原 `debian-us` 并存切换）：

```bash
debian-vr                           # 对标 debian-us：进入隔离的交互式 Debian bash -i 会话
debian-vr rg -n "pattern" /root     # 直接在相同隔离环境内执行单条命令
```

### 4.2 常用命令行参数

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
| `--no-rewrite` | 关闭 CMODX 指令改写，仅使用 `SECCOMP_RET_TRAP`（`SIGSYS`）模式 |
| `--probe` | 检测宿主机内核与 SELinux 能力并退出 |

### 4.3 Custom Termux 会话抽屉识别
`/root/termux-app` 中的 `SessionProcessInspector` 已同步识别 `vroot` 守护父进程（见同目录下的单元测试验证）：通过 `vroot-debian` 启动容器后，侧边栏会话列表与 `proot` 一致显示 `debian · bash`、`debian · agy` 等实时前台进程标签。

---

## 5. 实测性能数据

### 5.1 测试说明
- **同机对照环境（`Native` / `vroot (CMODX)` / `vroot (SIGSYS)`）**：ARM64 Linux 6.12（Debian 13 `avf` 虚拟机），非特权账号 `uid=65534`，`vroot` 均开启 `-0 -l`。
- **本机 Termux `proot` 参考基线**：本机 Android 16 Custom Termux `proot-distro`（`-0 --link2symlink`）内运行同一份测试脚本所得实测耗时（宿主机单核基础系统调用延迟更低，`getpid` 为 `0.15 µs`）。

### 5.2 系统调用微基准（单次调用平均耗时，越小越快）

| 系统调用场景 | Native (`avf`) | `vroot` (CMODX) | `vroot` (`--no-rewrite`) | 本机 Termux `proot` (`-0 -l`) |
| :--- | ---: | ---: | ---: | ---: |
| `getpid()`（直通） | `0.33 µs` | `0.21–0.41 µs` | `0.39 µs` | `0.15 µs` |
| `getuid()`（`-0` 伪 root） | `0.21 µs` | **`0.03 µs`** | `1.17 µs` | `50.33 µs` |
| `fstat(fd)`（`-0` 默认） | `0.21 µs` | **`0.28 µs`** | `0.33 µs` | `60.66 µs` |
| `faccessat(/usr/lib/nonexist)` | `0.34 µs` | **`0.61 µs`** | `1.85 µs` | `80.10 µs` |
| `fstatat(dirfd, leaf, NOFOLLOW)` | `0.38 µs` | **`0.69 µs`** | `1.86 µs` | `110.05 µs` |
| `stat(/etc/passwd)` | `0.52 µs` | **`2.48 µs`** | `3.60 µs` | `86.57 µs` |
| `openat + close(/etc/passwd)` | `1.19 µs` | **`2.68 µs`** | `3.95 µs` | `95.18 µs` |

### 5.3 真实工作负载对比（越小越快）

| 工作负载（预热后实测） | Native (`avf`) | `vroot` (CMODX) | `vroot` (`--no-rewrite`) | `vroot` / Native | 本机 Termux `proot` (`-0 -l`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `git status`（1,000 文件仓库 ×5 次） | `102.2 ms` | **`141.6 ms`** | `175.0 ms` | `1.39x` | `647.2 ms` |
| `ripgrep (rg)` 检索 1,000 文件（×5 次） | `432.8 ms` | **`555.5 ms`** | `362.4 ms` | `1.28x` | `283.5 ms` |
| Python 启动 + 1,000 文件 `os.walk` + `stat` | `48.0 ms` | **`108.6 ms`** | `81.3 ms` | `2.27x` | `486.6 ms` |
| GCC `-O2` 编译链接 9 个 C 编译单元 | `575.6 ms` | **`628.7 ms`** | `656.1 ms` | `1.09x` | `2162.8 ms` |
| Go 构建 + 4 goroutine 并发遍历 1,000 文件 | `88.3 ms` | **`214.1 ms`** | `439.0 ms` | `2.42x` | — |
| `tar -xf` 解压含 250 组硬链接的 500 个文件 | `24.9 ms` | **`68.3 ms`** | `55.8 ms` | `2.75x` | `401.2 ms` |

---

## 6. 适用条件与已知边界

1. **宿主执行权限前提**：`vroot` 依赖宿主根文件系统所在挂载点未挂载 `MS_NOEXEC`（Custom Termux `targetSdk=28` 的 `/data/data/com.termux/files` 满足），且需要 SELinux `execmem` 权限以分配跳板页（若未来特定 ROM 限制 `/proc/self/mem` 写入，`vroot` 会跳过 CMODX 改写并自动运行在纯 `SIGSYS` 模式）。
2. **安全边界定位**：与 `proot` 相同，`vroot` 用于非特权开发环境下的文件系统路径重定位与伪 root 兼容，**不是安全隔离沙箱**；被加载的客户机代码与运行时处于同一进程地址空间，不应用于隔离不可信恶意二进制。
3. **`-0` 与 `--strict-id0` 的分工**：日常开发、Agent 运行、编译与检索建议使用默认 `-0`（`fstat(fd)` 完全直通内核）；运行 `dpkg` / `apt` 等会校验已打开文件描述符 `st_uid == 0` 的程序时使用 `--strict-id0`（`vroot-debian` 在直接调用 `apt`/`apt-get`/`dpkg` 时会自动切换）。
4. **不支持嵌套于 `proot` 内部运行**：`proot` 的 `ptrace` 追踪器会吞掉被追踪进程的 `SIGSYS` 信号，因此需在外层原生 Termux 会话中直接运行 `vroot` / `vroot-debian`。
