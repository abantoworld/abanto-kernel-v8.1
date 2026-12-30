OUTPUT_FORMAT(elf64-littleaarch64)
OUTPUT_ARCH(aarch64)
ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x0000000007000000;

    .text ALIGN(0x1000) : {
        KEEP(*(.text._start))
        KEEP(*(.text._bridge_entry))
        *(.text .text.*)
    } :text

    . = ALIGN(0x1000);

    .rodata ALIGN(0x1000) : {
        *(.rodata .rodata.*)
    } :rodata

    . = ALIGN(0x1000);

    .data ALIGN(0x1000) : {
        *(.data .data.*)
    } :data

    .bss ALIGN(0x1000) : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
    }
}
