OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(module_init)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x0000000002000000;

    .text ALIGN(0x1000) : {
        *(.text.module_init)
        *(.text.module_unload)
        *(.text .text.*)
    } :text

    . = ALIGN(0x1000);

    .rodata ALIGN(0x1000) : {
        KEEP(*(.adm_exports))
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

    . = ALIGN(0x1000);

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
    }
}
