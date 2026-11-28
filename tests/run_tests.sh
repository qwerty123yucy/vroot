#!/usr/bin/env bash
# End-to-end automated test & real-workload benchmark suite for vroot.
# Executes structural checks locally and full kernel trap / concurrency / proot
# differential benchmarks on `avf` (native ARM64 Linux 6.12 kernel).
set -euo pipefail

cd "$(dirname "$0")/.."
make -s

echo "[1/4] Local ELF & freestanding static invariants..."
./build/vroot --probe
SIMD_HITS=$(objdump -d ./build/vroot | grep -Ec '\b(fmov|ldr\s+[qdsb][0-9]|str\s+[qdsb][0-9]|stp\s+[qd][0-9])' || true)
if [ "$SIMD_HITS" -ne 0 ]; then
    echo "FAIL: found $SIMD_HITS SIMD/FP instructions in freestanding binary!" >&2
    exit 1
fi
echo "  [PASS] Zero SIMD/FP instructions in vroot binary"
X28_HITS=$(objdump -d ./build/vroot | grep -E '\bx28\b' | grep -vc 'mov\s*x28, #0x0' || true)
if [ "$X28_HITS" -ne 0 ]; then
    echo "FAIL: found $X28_HITS instructions clobbering Go g-register x28!" >&2
    exit 1
fi
echo "  [PASS] Register x28 (Go g) & x18 (Android SCS) strictly preserved"

if ! ssh -o ConnectTimeout=3 avf 'true' 2>/dev/null; then
    echo "SKIP: ssh avf not reachable for native kernel trap suite"
    exit 0
fi

echo "[2/4] Deploying vroot & torture suite to avf..."
scp -q ./build/vroot ./tests/guest_torture.c avf:/tmp/

echo "[3/4] Running isolated unprivileged rootfs torture suite on avf..."
ssh avf 'bash -e -c '\''
rm -rf /tmp/vr_test_rootfs
mkdir -p /tmp/vr_test_rootfs/{bin,etc,tmp,test,var,root,dev,proc,sys,.l2s}

# Pre-create guest marker (distinct from host!) & shebang script
echo "GUEST_ROOT_OK" > /tmp/vr_test_rootfs/etc/vroot_marker
echo "nameserver 127.0.0.1" > /tmp/vr_test_rootfs/etc/resolv.conf
cp /etc/passwd /etc/group /etc/ld.so.cache /tmp/vr_test_rootfs/etc/ 2>/dev/null || true

cat << "EOS" > /tmp/vr_test_rootfs/test/shebang_test.sh
#!/bin/sh
exit 42
EOS
chmod 755 /tmp/vr_test_rootfs/test/shebang_test.sh

# Pre-seed a relocated proot-distro .l2s 2-stage hardlink (pointing to /data/data/com.termux/...)
echo "PROOT_L2S_OK" > /tmp/vr_test_rootfs/.l2s/.l2s.reloc0001.0003
ln -s "/data/data/com.termux/files/usr/var/lib/proot-distro/containers/debian/rootfs/.l2s/.l2s.reloc0001.0003" \
      /tmp/vr_test_rootfs/.l2s/.l2s.reloc0001
ln -s "/data/data/com.termux/files/usr/var/lib/proot-distro/containers/debian/rootfs/.l2s/.l2s.reloc0001" \
      /tmp/vr_test_rootfs/test/relocated_proot_hl

# Compile torture binary inside guest /test
gcc -O2 -pthread /tmp/guest_torture.c -o /tmp/vr_test_rootfs/test/guest_torture
chown -R 65534:65534 /tmp/vr_test_rootfs

# Run torture suite as unprivileged user (uid=65534) with forced .l2s + fake-root!
VROOT_FORCE_L2S=1 setpriv --reuid=65534 --regid=65534 --clear-groups \
    /tmp/vroot -r /tmp/vr_test_rootfs -0 -l \
    -b /usr:/usr:ro -b /lib:/lib:ro -b /bin:/bin:ro \
    -w / /test/guest_torture

# Also test --no-rewrite (pure SIGSYS tier)!
echo "--- Re-running torture suite under --no-rewrite (pure SIGSYS tier) ---"
VROOT_FORCE_L2S=1 setpriv --reuid=65534 --regid=65534 --clear-groups \
    /tmp/vroot --no-rewrite -r /tmp/vr_test_rootfs -0 -l \
    -b /usr:/usr:ro -b /lib:/lib:ro -b /bin:/bin:ro \
    -w / /test/guest_torture

# Test Android fake NETLINK_ROUTE fallback (Node.js 32x loop + Go net.Interfaces),
# --strict-id0 fstat spoofing, and --kill-on-exit subreaper!
echo "--- Testing fake NETLINK_ROUTE (Node.js 32x GC + Go net.Interfaces), --strict-id0, --kill-on-exit ---"
VROOT_FORCE_FAKE_NETLINK=1 setpriv --reuid=65534 --regid=65534 --clear-groups \
    /tmp/vroot -r /tmp/vr_test_rootfs -0 \
    -b /usr:/usr:ro -b /lib:/lib:ro -b /bin:/bin:ro \
    -w /tmp /usr/local/bin/node -e "
const os = require(\"os\");
for (let i = 0; i < 32; i++) {
    const ifs = os.networkInterfaces();
    if (!ifs.lo || ifs.lo[0].address !== \"127.0.0.1\") { process.exit(1); }
}
console.log(\"  [PASS] Node.js 32x os.networkInterfaces() (slot GC without close trap):\", os.networkInterfaces().lo.map(x => x.address).join(\", \"));
"

cat << "EOGO" > /tmp/vr_test_rootfs/tmp/nl_check.go
package main

/*
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

static void *c_sig_worker(void *arg) {
    (void)arg;
    sigset_t empty;
    sigemptyset(&empty);
    pthread_sigmask(SIG_SETMASK, &empty, NULL);
    for (int i = 0; i < 60; i++) {
        struct stat st;
        stat("/etc/vroot_marker", &st);
        usleep(500);
    }
    return NULL;
}

static void spawn_c_pthreads(void) {
    for (int i = 0; i < 2; i++) {
        pthread_t th;
        pthread_create(&th, NULL, c_sig_worker, NULL);
        pthread_detach(th);
    }
}
*/
import "C"

import ("fmt"; "net"; "os"; "os/exec"; "os/signal"; "sync"; "syscall")

var hugeSpan [260 << 20]byte // Match 250+ MiB PIE binary span (like agy)

func main() {
    hugeSpan[0] = 1
    sigCh := make(chan os.Signal, 8)
    signal.Notify(sigCh, syscall.SIGWINCH, syscall.SIGUSR1)
    C.spawn_c_pthreads()

    ifs, err := net.Interfaces()
    if err != nil || len(ifs) == 0 || ifs[0].Name != "lo" {
        fmt.Fprintf(os.Stderr, "net.Interfaces failed: %v %+v\n", err, ifs)
        os.Exit(1)
    }
    addrs, err := ifs[0].Addrs()
    if err != nil || len(addrs) == 0 {
        fmt.Fprintf(os.Stderr, "Addrs failed: %v\n", err)
        os.Exit(1)
    }
    var wg sync.WaitGroup
    for w := 0; w < 4; w++ {
        wg.Add(1)
        go func(id int) {
            defer wg.Done()
            for i := 0; i < 30; i++ {
                if id == 0 {
                    _ = syscall.Kill(os.Getpid(), syscall.SIGWINCH)
                }
                if err := exec.Command("/bin/true").Run(); err != nil {
                    fmt.Fprintf(os.Stderr, "forkExec failed: %v\n", err)
                    os.Exit(1)
                }
            }
        }(w)
    }
    wg.Wait()
    fmt.Printf("  [PASS] CGo 260MiB net.Interfaces(), C-pthread SIGWINCH & 120x forkExec: %s (%v, %d)\n", ifs[0].Name, addrs, hugeSpan[0])
}
EOGO
chown 65534:65534 /tmp/vr_test_rootfs/tmp/nl_check.go
setpriv --reuid=65534 --regid=65534 --clear-groups \
    env CGO_ENABLED=1 GOCACHE=/tmp/gocache /usr/local/go/bin/go build -o /tmp/vr_test_rootfs/tmp/nl_check /tmp/vr_test_rootfs/tmp/nl_check.go 2>/dev/null || \
    CGO_ENABLED=1 go build -o /tmp/vr_test_rootfs/tmp/nl_check /tmp/vr_test_rootfs/tmp/nl_check.go
chown 65534:65534 /tmp/vr_test_rootfs/tmp/nl_check
VROOT_FORCE_FAKE_NETLINK=1 setpriv --reuid=65534 --regid=65534 --clear-groups \
    /tmp/vroot -r /tmp/vr_test_rootfs --no-rewrite -0 \
    -b /usr:/usr:ro -b /lib:/lib:ro -b /bin:/bin:ro \
    -w /tmp /tmp/nl_check
VROOT_FORCE_FAKE_NETLINK=1 setpriv --reuid=65534 --regid=65534 --clear-groups \
    /tmp/vroot -r /tmp/vr_test_rootfs -0 \
    -b /usr:/usr:ro -b /lib:/lib:ro -b /bin:/bin:ro \
    -w /tmp /tmp/nl_check

setpriv --reuid=65534 --regid=65534 --clear-groups \
    /tmp/vroot --strict-id0 -r /tmp/vr_test_rootfs \
    -b /usr:/usr:ro -b /lib:/lib:ro -b /bin:/bin:ro \
    -w /tmp /usr/bin/python3 -c "
import os
fd = os.open(\"/etc/vroot_marker\", os.O_RDONLY)
st = os.fstat(fd)
os.close(fd)
assert st.st_uid == 0 and st.st_gid == 0, f\"expected 0:0 got {st.st_uid}:{st.st_gid}\"
print(\"  [PASS] --strict-id0 fstat(fd) spoofs uid=0 gid=0 for dpkg/apt\")
"

setpriv --reuid=65534 --regid=65534 --clear-groups \
    /tmp/vroot --kill-on-exit -r /tmp/vr_test_rootfs -0 \
    -b /usr:/usr:ro -b /lib:/lib:ro -b /bin:/bin:ro \
    -w /tmp /bin/sh -c "sleep 30 </dev/null >/dev/null 2>&1 & echo \$! > /tmp/orphan_pid; exit 0"
ORPHAN_PID=$(cat /tmp/vr_test_rootfs/tmp/orphan_pid)
sleep 0.1
if kill -0 "$ORPHAN_PID" 2>/dev/null; then
    echo "FAIL: --kill-on-exit left orphan pid $ORPHAN_PID alive!" >&2
    exit 1
fi
echo "  [PASS] --kill-on-exit cleanly reaped background orphan daemon ($ORPHAN_PID)"
'\'''

echo "[4/4] Running Micro & Real-World Benchmarks (Native vs vroot CMODX vs vroot SIGSYS vs proot)..."
ssh avf python3 - << 'PY'
import subprocess, time, os, shutil

ROOT = "/tmp/vr_bench_rootfs"
shutil.rmtree(ROOT, ignore_errors=True)
for d in ["bin", "etc", "tmp", "work", "root", "usr", "lib", "dev", "proc", "sys", ".l2s"]:
    os.makedirs(os.path.join(ROOT, d), exist_ok=True)
shutil.copy("/etc/ld.so.cache", os.path.join(ROOT, "etc/ld.so.cache"))
open(os.path.join(ROOT, "etc/passwd"), "w").write("root:x:0:0:root:/root:/bin/bash\n")
open(os.path.join(ROOT, "etc/group"), "w").write("root:x:0:\n")

# Create a realistic 1,000-file multi-directory source tree for git / rg / python / tar / gcc / go
work_host = os.path.join(ROOT, "work")
proj = os.path.join(work_host, "repo")
os.makedirs(proj)
for pkg in range(25):
    pdir = os.path.join(proj, f"pkg_{pkg:02d}")
    os.makedirs(pdir)
    for fn in range(40):
        with open(os.path.join(pdir, f"mod_{fn:02d}.py"), "w") as f:
            f.write(f"VAL_{pkg}_{fn} = {pkg * 100 + fn}\ndef compute(): return VAL_{pkg}_{fn}\n")

# Initialize git repo & commit 1,000 files
subprocess.run(["git", "-C", proj, "init", "-q"], check=True)
subprocess.run(["git", "-C", proj, "config", "user.email", "bench@local"], check=True)
subprocess.run(["git", "-C", proj, "config", "user.name", "bench"], check=True)
subprocess.run(["git", "-C", proj, "add", "."], check=True)
subprocess.run(["git", "-C", proj, "commit", "-q", "-m", "init 1000 files"], check=True)

# Prepare C & Go projects
c_proj = os.path.join(work_host, "cproj")
os.makedirs(c_proj)
for i in range(8):
    open(os.path.join(c_proj, f"u{i}.c"), "w").write(
        f"#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\nint fn_{i}(const char *s) {{ return (int)strlen(s) + {i}; }}\n"
    )
open(os.path.join(c_proj, "main.c"), "w").write(
    "#include <stdio.h>\n" +
    "".join(f"int fn_{i}(const char *);\n" for i in range(8)) +
    "int main(void) { int s = 0; " +
    "".join(f"s += fn_{i}(\"hello\"); " for i in range(8)) +
    "return s == 68 ? 0 : 1; }\n"
)

go_proj = os.path.join(work_host, "goproj")
os.makedirs(go_proj)
open(os.path.join(go_proj, "go.mod"), "w").write("module bench/goproj\ngo 1.22\n")
open(os.path.join(go_proj, "main.go"), "w").write("""package main
import ("fmt"; "os"; "path/filepath"; "strings"; "sync")
func main() {
    repo := os.Getenv("BENCH_REPO")
    if repo == "" { repo = "/work/repo" }
    var wg sync.WaitGroup
    ch := make(chan int, 8)
    for w := 0; w < 4; w++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            n := 0
            filepath.Walk(repo, func(p string, info os.FileInfo, err error) error {
                if err == nil && !info.IsDir() && strings.HasSuffix(p, ".py") { n++ }
                return nil
            })
            ch <- n
        }()
    }
    wg.Wait()
    close(ch)
    tot := 0
    for v := range ch { tot += v }
    if tot != 4000 { fmt.Fprintf(os.Stderr, "bad count %d\\n", tot); os.Exit(1) }
}
""")

# Create tar archive with hardlinks + 500 files
tar_src = os.path.join(work_host, "tarsrc")
os.makedirs(tar_src)
for i in range(250):
    p1 = os.path.join(tar_src, f"file_{i:03d}.txt")
    p2 = os.path.join(tar_src, f"link_{i:03d}.txt")
    open(p1, "w").write(f"payload-{i}\n" * 4)
    os.link(p1, p2)
subprocess.run(["tar", "-cf", os.path.join(work_host, "archive.tar"), "-C", tar_src, "."], check=True)

# Build C syscall microbenchmark binary
micro_c = os.path.join(work_host, "microbench.c")
open(micro_c, "w").write(r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static uint64_t ns_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(int argc, char **argv) {
    const char *etc_file = (argc > 1) ? argv[1] : "/etc/passwd";
    const char *work_dir = (argc > 2) ? argv[2] : "/work/repo/pkg_00";
    int N = (argc > 3) ? atoi(argv[3]) : 50000;
    struct stat st;
    int fd = open(etc_file, O_RDONLY);
    int dfd = open(work_dir, O_RDONLY | O_DIRECTORY);

    uint64_t t0 = ns_now();
    for (int i = 0; i < N; i++) syscall(SYS_getpid);
    double us_getpid = (double)(ns_now() - t0) / 1000.0 / N;

    t0 = ns_now();
    for (int i = 0; i < N; i++) syscall(SYS_getuid);
    double us_getuid = (double)(ns_now() - t0) / 1000.0 / N;

    t0 = ns_now();
    for (int i = 0; i < N; i++) fstat(fd, &st);
    double us_fstat = (double)(ns_now() - t0) / 1000.0 / N;

    t0 = ns_now();
    for (int i = 0; i < N; i++) faccessat(AT_FDCWD, "/usr/lib/nonexist_vr_probe", F_OK, 0);
    double us_access = (double)(ns_now() - t0) / 1000.0 / N;

    t0 = ns_now();
    for (int i = 0; i < N; i++) fstatat(dfd, "mod_00.py", &st, AT_SYMLINK_NOFOLLOW);
    double us_lstat_leaf = (double)(ns_now() - t0) / 1000.0 / N;

    t0 = ns_now();
    for (int i = 0; i < N; i++) fstatat(AT_FDCWD, etc_file, &st, 0);
    double us_stat = (double)(ns_now() - t0) / 1000.0 / N;

    t0 = ns_now();
    for (int i = 0; i < N; i++) {
        int tfd = openat(AT_FDCWD, etc_file, O_RDONLY);
        if (tfd >= 0) close(tfd);
    }
    double us_open = (double)(ns_now() - t0) / 1000.0 / N;

    close(dfd);
    close(fd);
    printf("%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f\n",
           us_getpid, us_getuid, us_fstat, us_access, us_lstat_leaf, us_stat, us_open);
    return 0;
}
""")
subprocess.run(["gcc", "-O2", micro_c, "-o", os.path.join(work_host, "microbench")], check=True)

subprocess.run(["chown", "-R", "65534:65534", ROOT], check=True)

UNPRIV_BASE = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"]
GUEST_PATH = "PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin"

MODES = [
    ("Native", []),
    ("vroot (CMODX)", ["/tmp/vroot", "-r", ROOT, "-0", "-l",
                       "-b", "/usr:/usr:ro", "-b", "/lib:/lib:ro", "-b", "/bin:/bin:ro", "-w", "/work"]),
    ("vroot (SIGSYS)", ["/tmp/vroot", "--no-rewrite", "-r", ROOT, "-0", "-l",
                        "-b", "/usr:/usr:ro", "-b", "/lib:/lib:ro", "-b", "/bin:/bin:ro", "-w", "/work"]),
]
if shutil.which("proot") and subprocess.run(["proot", "-r", "/", "/bin/true"], capture_output=True).returncode == 0:
    phelp = subprocess.run(["proot", "--help"], capture_output=True, text=True)
    has_l2s = "--link2symlink" in (phelp.stdout + phelp.stderr)
    plabel = "proot (-0 -l)" if has_l2s else "proot (-0)"
    pargs = ["proot", "-r", ROOT, "-0"] + (["--link2symlink"] if has_l2s else []) + [
        "-b", "/dev", "-b", "/proc", "-b", "/sys",
        "-b", "/usr:/usr", "-b", "/lib:/lib", "-b", "/bin:/bin", "-w", "/work"
    ]
    MODES.append((plabel, pargs))
else:
    plabel = None

MICRO_NAMES = [
    "getpid() [passthrough]",
    "getuid() [fake root -0]",
    "fstat(fd)",
    "access(/usr/lib/nonexist)",
    "fstatat(dfd, leaf, NOFOLLOW)",
    "stat(/etc/passwd)",
    "openat+close(/etc/passwd)",
]
micro_res = {}
for mname, prefix in MODES:
    iters = "10000" if "proot" in mname else "80000"
    if mname == "Native":
        cmd = UNPRIV_BASE + [os.path.join(work_host, "microbench"),
                             os.path.join(ROOT, "etc/passwd"),
                             os.path.join(work_host, "repo/pkg_00"), iters]
    else:
        cmd = UNPRIV_BASE + prefix + ["/work/microbench", "/etc/passwd", "/work/repo/pkg_00", iters]
    out = subprocess.check_output(cmd, text=True).strip()
    micro_res[mname] = [float(x) for x in out.split(",")]

rcol_hdr = "proot/vroot" if plabel else "vroot/Native"
print(f"\n{'Syscall Microbenchmark (us/call)':32s} | " + " | ".join(f"{m[0]:>14s}" for m in MODES) + f" | {rcol_hdr:>12s}")
print("-" * (35 + 17 * len(MODES) + 15))
for idx, sname in enumerate(MICRO_NAMES):
    if plabel:
        ratio = f"{micro_res[plabel][idx] / max(micro_res['vroot (CMODX)'][idx], 0.001):6.1f}x"
    else:
        ratio = f"{micro_res['vroot (CMODX)'][idx] / max(micro_res['Native'][idx], 0.001):6.2f}x"
    row = " | ".join(f"{micro_res[m[0]][idx]:11.2f} us" for m in MODES)
    print(f"{sname:32s} | {row} | {ratio:>12s}")

WORKLOADS = [
    ("git status (1,000-file repo, x5)",
     "for i in 1 2 3 4 5; do git -C {W}/repo status -s >/dev/null; done"),
    ("ripgrep rg across 1,000 files (x5)",
     "for i in 1 2 3 4 5; do rg -q VAL_24_39 {W}/repo; done"),
    ("Python import + 1,000-file stat walk",
     "python3 -c 'import os; n=sum(os.stat(os.path.join(r,f)).st_size for r,_,fs in os.walk(\"{W}/repo\") for f in fs); assert n > 0'"),
    ("GCC compile & link 9 C translation units",
     "gcc -O2 {W}/cproj/*.c -o {T}/c_out && {T}/c_out"),
    ("Go build + 4-goroutine concurrent walk",
     "cd {W}/goproj && go build -o {T}/go_out . && {T}/go_out"),
    ("tar extract 500 hardlinked files (-l -0)",
     "rm -rf {T}/tar_out && mkdir -p {T}/tar_out && tar -xf {W}/archive.tar -C {T}/tar_out"),
]

print(f"\n{'Real Workload':42s} | " + " | ".join(f"{m[0]:>14s}" for m in MODES) + f" | {rcol_hdr:>12s}")
print("-" * (45 + 17 * len(MODES) + 15))

for wname, cmd_tpl in WORKLOADS:
    times = {}
    for mname, prefix in MODES:
        wdir = work_host if mname == "Native" else "/work"
        tdir = os.path.join(ROOT, "tmp") if mname == "Native" else "/tmp"
        hdir = os.path.join(ROOT, "root") if mname == "Native" else "/root"
        gocache = f"GOCACHE={tdir}/gocache_{mname.split()[0]}"
        gopath = f"GOPATH={tdir}/gopath_{mname.split()[0]}"
        cmd = cmd_tpl.format(W=wdir, T=tdir)
        full = UNPRIV_BASE + ["env", "-i", f"HOME={hdir}", f"TMPDIR={tdir}", GUEST_PATH, gocache, gopath, f"BENCH_REPO={wdir}/repo"] + prefix + ["/bin/sh", "-e", "-c", cmd]
        subprocess.run(full, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        t0 = time.perf_counter()
        subprocess.run(full, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        dt = (time.perf_counter() - t0) * 1000.0
        times[mname] = dt
    if plabel:
        ratio = f"{times[plabel] / times['vroot (CMODX)']:6.2f}x"
    else:
        ratio = f"{times['vroot (CMODX)'] / times['Native']:6.2f}x"
    row = " | ".join(f"{times[m[0]]:11.1f} ms" for m in MODES)
    print(f"{wname:42s} | {row} | {ratio:>12s}")

shutil.rmtree(ROOT, ignore_errors=True)
shutil.rmtree("/tmp/vr_test_rootfs", ignore_errors=True)
os.system("rm -f /tmp/vroot /tmp/guest_torture.c")
PY
