OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)
PHDRS
{
    code PT_LOAD FLAGS(5);
    constants PT_LOAD FLAGS(4);
    stack PT_GNU_STACK FLAGS(6);
}
SECTIONS
{
    . = 0x400000;
    .text : { KEEP(*(.text.start)) *(.text) } :code
    . = ALIGN(0x1000);
    .rodata : { *(.rodata) } :constants
    .data : { *(.data) } :NONE
    .bss : { *(.bss) *(COMMON) } :NONE
    ASSERT(SIZEOF(.data) == 0 && SIZEOF(.bss) == 0, "Core0 has no writable static objects")
    /DISCARD/ : { *(.note.GNU-stack) *(.comment) }
}
