OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
PHDRS
{
    code PT_LOAD FLAGS(5);
    constants PT_LOAD FLAGS(4);
    storage PT_LOAD FLAGS(6);
    stack PT_GNU_STACK FLAGS(6);
}
SECTIONS
{
    . = 0x400000;
    .text : { KEEP(*(.text.start)) *(.text .text.*) } :code
    . = ALIGN(4096);
    /* Keep placement anchors present even for applications without constants. */
    .aura.robase : { BYTE(0) } :constants
    .rodata : { BYTE(0) *(.rodata .rodata.*) } :constants
    .eh_frame : { LONG(0) } :constants
    . = ALIGN(4096);
    .data : { *(.data .data.*) } :storage
    .bss (NOLOAD) : { *(.bss .bss.*) *(COMMON) } :storage
    /DISCARD/ : { *(.note.GNU-stack) *(.comment) }
}
