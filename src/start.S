/* src/start.S — Entry point, seccomp-allowed syscall gate, and signal restorer.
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
