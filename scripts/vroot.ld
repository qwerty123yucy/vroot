/* vroot linker script — fixed high base (192 GiB = 0x3000000000)
 *
 * Keeps [0x400000 .. 0x3000000000) clear for non-PIE ET_EXEC guests (e.g. cc1),
 * leaves [__vr_image_end .. 0x4000000000) open for kernel brk(), and stays well
 * inside 39-bit AArch64 virtual address spaces (512 GiB ceiling).
 *
 * 64 KiB alignment between RX and RW PT_LOAD segments guarantees valid mmap
 * page boundaries across 4 KiB, 16 KiB (Android 15/16), and 64 KiB kernels.
 */
ENTRY(_start)

PHDRS
{
    text  PT_LOAD FILEHDR PHDRS FLAGS(5); /* PF_R | PF_X */
    data  PT_LOAD FLAGS(6);               /* PF_R | PF_W */
    stack PT_GNU_STACK FLAGS(6);          /* PF_R | PF_W (non-executable stack) */
}

SECTIONS
{
    __vr_image_start = 0x3000000000;
    . = __vr_image_start + SIZEOF_HEADERS;

    .text : ALIGN(64) {
        KEEP(*(.text.gate))
        *(.text .text.*)
    } :text

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    } :text

    . = ALIGN(0x10000);
    __vr_rw_start = .;

    .data : ALIGN(16) {
        *(.data .data.*)
    } :data

    .bss : ALIGN(16) {
        *(.bss .bss.* COMMON)
    } :data

    . = ALIGN(0x4000);
    __vr_image_end = .;

    /DISCARD/ : {
        *(.eh_frame* .note* .comment .gnu.hash .hash .dynsym .dynstr)
    }
}
