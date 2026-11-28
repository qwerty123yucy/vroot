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
 * Uses ONLY 48 bytes on the guest stack (strictly inside Go's 128-byte
 * _StackSmall nosplit floor so contiguous 2K/4K goroutine stacks in stackpool
 * never overflow into adjacent goroutines!). When a syscall is trapped,
 * vr_tramp_common atomically switches sp onto a dedicated 16 KiB stack in
 * g_tstack_pool[32] before invoking C code.
 */
    .balign 16
    .global vr_svc_tramp_tpl
    .global vr_svc_tramp_back1
    .global vr_svc_tramp_back2
    .global vr_svc_tramp_bmap
    .global vr_svc_tramp_disp
    .global vr_svc_tramp_tpl_end

vr_svc_tramp_tpl:
    sub     sp, sp, #48
    stp     x16, x17, [sp, #0]
    mrs     x16, nzcv
    str     x16, [sp, #16]

    cmp     w8, #512
    b.hs    .Lpassthrough
    ldr     x16, vr_svc_tramp_bmap
    lsr     w17, w8, #6
    ldr     x17, [x16, w17, uxtw #3]
    lsr     x17, x17, x8
    tbnz    x17, #0, .Ltrapped

.Lpassthrough:
    ldr     x16, [sp, #16]
    msr     nzcv, x16
    ldp     x16, x17, [sp, #0]
    add     sp, sp, #48
    svc     #0
vr_svc_tramp_back1:
    b       vr_svc_tramp_back1      /* patched to: b (S + 4) */

.Ltrapped:
    stp     x14, x15, [sp, #32]
    adr     x16, .Ltramp_resume
    str     x16, [sp, #24]
    ldr     x16, vr_svc_tramp_disp
    br      x16

.Ltramp_resume:
    ldr     x16, [sp, #16]
    msr     nzcv, x16
    ldp     x16, x17, [sp, #0]
    add     sp, sp, #48
vr_svc_tramp_back2:
    b       vr_svc_tramp_back2      /* patched to: b (S + 4) */

    .balign 8
vr_svc_tramp_bmap:
    .quad   0
vr_svc_tramp_disp:
    .quad   0
vr_svc_tramp_tpl_end:

/* -------------------------------------------------------------------------
 * Central CMODX dispatcher trampoline (switches sp onto 16 KiB slot in .bss)
 *
 * Frame on 16 KiB trampoline stack (208 bytes, 16-byte aligned):
 *   [0..144]  struct vr_tramp_frame regs[0..18]
 *   [152]     x29
 *   [160]     x30
 *   [168]     nzcv (unused by C)
 *   [176]     saved guest_sp
 *   [184]     pc (unused by C)
 *   [192]     slot index (0..31)
 */
    .balign 16
    .global vr_tramp_common
    .type vr_tramp_common, %function
vr_tramp_common:
    adrp    x14, g_tstack_inuse
    add     x14, x14, :lo12:g_tstack_inuse
1:
    ldaxr   w15, [x14]
    mvn     w16, w15
    cbz     w16, .Ltramp_fallback_svc
    rbit    w16, w16
    clz     w16, w16                /* w16 = slot (0..31) */
    mov     w17, #1
    lsl     w17, w17, w16
    orr     w15, w15, w17
    stlxr   w17, w15, [x14]
    cbnz    w17, 1b

    adrp    x14, g_tstack_pool
    add     x14, x14, :lo12:g_tstack_pool
    add     x15, x16, #1
    lsl     x15, x15, #14           /* (slot + 1) * 16384 */
    add     x14, x14, x15
    sub     x14, x14, #208          /* 208-byte frame at top of 16 KiB stack */

    mov     x15, sp                 /* x15 = guest_sp */
    mov     sp, x14                 /* switch onto 16 KiB vroot stack */

    stp     x0,  x1,  [sp, #0]
    stp     x2,  x3,  [sp, #16]
    stp     x4,  x5,  [sp, #32]
    stp     x6,  x7,  [sp, #48]
    stp     x8,  x9,  [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    ldp     x0,  x1,  [x15, #32]    /* original x14, x15 */
    stp     x0,  x1,  [sp, #112]
    ldp     x0,  x1,  [x15, #0]     /* original x16, x17 */
    stp     x0,  x1,  [sp, #128]
    str     x18,      [sp, #144]
    stp     x29, x30, [sp, #152]
    str     x15,      [sp, #176]    /* saved guest_sp */
    str     x16,      [sp, #192]    /* slot index */

    mov     x0, sp
    bl      vr_tramp_dispatch

    ldp     x0,  x1,  [sp, #0]
    ldp     x2,  x3,  [sp, #16]
    ldp     x4,  x5,  [sp, #32]
    ldp     x6,  x7,  [sp, #48]
    ldp     x8,  x9,  [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldr     x18,      [sp, #144]
    ldp     x29, x30, [sp, #152]
    ldr     x15,      [sp, #176]    /* guest_sp */
    ldr     w16,      [sp, #192]    /* slot index */

    mov     sp, x15                 /* switch back to guest_sp */

    adrp    x14, g_tstack_inuse
    add     x14, x14, :lo12:g_tstack_inuse
    mov     w17, #1
    lsl     w17, w17, w16
2:
    ldxr    w15, [x14]
    bic     w15, w15, w17
    stlxr   w16, w15, [x14]
    cbnz    w16, 2b

    ldp     x14, x15, [sp, #32]
    ldr     x16, [sp, #24]          /* &.Ltramp_resume */
    br      x16

.Ltramp_fallback_svc:
    ldp     x14, x15, [sp, #32]
    ldr     x16, [sp, #24]
    sub     x16, x16, #(.Ltramp_resume - .Lpassthrough)
    br      x16
    .size vr_tramp_common, . - vr_tramp_common

    .bss
    .balign 16
g_tstack_inuse:
    .zero   4
    .balign 16
g_tstack_pool:
    .zero   (32 * 16384)
