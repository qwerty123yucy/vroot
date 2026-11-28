/* src/start.S — Entry point, seccomp-allowed syscall gate, signal restorer,
 * and ARMv8 CMODX lazy-rewrite trampoline template.
 */

    .section .text.gate,"ax",%progbits
    .balign 64
    .global __vr_gate_start
__vr_gate_start:

/* long vr_gate_syscall6(long a0..a5 [x0..x5], long nr [x6]) */
    .global vr_gate_syscall6
    .type vr_gate_syscall6, %function
vr_gate_syscall6:
    mov     x8, x6
    svc     #0
    ret
    .size vr_gate_syscall6, . - vr_gate_syscall6

/* Signal restorer for SA_RESTORER */
    .global vr_sigrestore
    .type vr_sigrestore, %function
vr_sigrestore:
    mov     x8, #139                /* __NR_rt_sigreturn */
    svc     #0
    nop
    .size vr_sigrestore, . - vr_sigrestore

    .balign 16
    .global __vr_gate_end
__vr_gate_end:

/* ------------------------------------------------------------------------- */
    .text
    .balign 16
    .global _start
    .type _start, %function
_start:
    mov     x0, sp
    mov     x29, #0
    mov     x30, #0
    bl      vr_main
    mov     x8, #94                 /* __NR_exit_group */
    svc     #0
    brk     #0
    .size _start, . - _start

/* void vr_enter_guest(uintptr_t sp [x0], uintptr_t entry [x1])
 * Clears x0 (rtld_fini must be NULL for ld.so!) and all GPRs before jump.
 */
    .balign 16
    .global vr_enter_guest
    .type vr_enter_guest, %function
vr_enter_guest:
    mov     sp, x0
    mov     x16, x1
    msr     nzcv, xzr
    mov     x0, #0
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    mov     x7, #0
    mov     x8, #0
    mov     x9, #0
    mov     x10, #0
    mov     x11, #0
    mov     x12, #0
    mov     x13, #0
    mov     x14, #0
    mov     x15, #0
    mov     x17, #0
    mov     x18, #0
    mov     x19, #0
    mov     x20, #0
    mov     x21, #0
    mov     x22, #0
    mov     x23, #0
    mov     x24, #0
    mov     x25, #0
    mov     x26, #0
    mov     x27, #0
    mov     x28, #0
    mov     x29, #0
    mov     x30, #0
    br      x16
    .size vr_enter_guest, . - vr_enter_guest

/* -------------------------------------------------------------------------
 * Per-site CMODX trampoline template (copied into RX pool within +-128 MiB of S)
 *
 * Layout of struct vr_tramp_frame (192 bytes):
 *   [0..144]  x0..x18  (regs[0..18])
 *   [152]     x29
 *   [160]     x30
 *   [168]     nzcv
 *   [176]     guest sp
 *   [184]     guest pc (S + 4)
 *
 * Fast bitmap bypass: if nr >= 512 or bit[nr] == 0 in g_trapped_bitmap (covers
 * read, write, pread64, futex, epoll, mmap, clone, clone3, rt_sigreturn, exit),
 * restores x16/x17/nzcv/sp and executes `svc #0; b (S+4)` directly on the
 * guest's stack in ~8 instructions.
 */
    .balign 8
    .global vr_svc_tramp_tpl
    .global vr_svc_tramp_back1
    .global vr_svc_tramp_back2
    .global vr_svc_tramp_bmap
    .global vr_svc_tramp_disp
    .global vr_svc_tramp_ret
    .global vr_svc_tramp_tpl_end

vr_svc_tramp_tpl:
    sub     sp, sp, #192
    stp     x16, x17, [sp, #128]
    mrs     x16, nzcv
    str     x16, [sp, #168]

    cmp     w8, #512
    b.hs    .Lpassthrough
    ldr     x16, vr_svc_tramp_bmap
    lsr     w17, w8, #6
    ldr     x17, [x16, w17, uxtw #3]
    lsr     x17, x17, x8
    tbnz    x17, #0, .Ltrapped

.Lpassthrough:
    ldr     x16, [sp, #168]
    msr     nzcv, x16
    ldp     x16, x17, [sp, #128]
    add     sp, sp, #192
    svc     #0
vr_svc_tramp_back1:
    b       vr_svc_tramp_back1      /* patched to: b (S + 4) */

.Ltrapped:
    stp     x0,  x1,  [sp, #0]
    stp     x2,  x3,  [sp, #16]
    stp     x4,  x5,  [sp, #32]
    stp     x6,  x7,  [sp, #48]
    stp     x8,  x9,  [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    str     x18,      [sp, #144]
    stp     x29, x30, [sp, #152]
    add     x16, sp, #192
    str     x16,      [sp, #176]
    ldr     x16, vr_svc_tramp_ret
    str     x16,      [sp, #184]

    mov     x0, sp
    ldr     x16, vr_svc_tramp_disp
    blr     x16

    ldp     x0,  x1,  [sp, #0]
    ldp     x2,  x3,  [sp, #16]
    ldp     x4,  x5,  [sp, #32]
    ldp     x6,  x7,  [sp, #48]
    ldp     x8,  x9,  [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldr     x18,      [sp, #144]
    ldp     x29, x30, [sp, #152]
    ldr     x16,      [sp, #168]
    msr     nzcv, x16
    ldp     x16, x17, [sp, #128]
    add     sp, sp, #192
vr_svc_tramp_back2:
    b       vr_svc_tramp_back2      /* patched to: b (S + 4) */

    .balign 8
vr_svc_tramp_bmap:
    .quad   0
vr_svc_tramp_disp:
    .quad   0
vr_svc_tramp_ret:
    .quad   0
vr_svc_tramp_tpl_end:
