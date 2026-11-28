OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)
PHDRS
{
    code PT_LOAD FLAGS(5);
    constants PT_LOAD FLAGS(4);
    runtime PT_LOAD FLAGS(6);
    stack PT_GNU_STACK FLAGS(6);
}
SECTIONS
{
    . = 0x400000;
    .text : { KEEP(*(.text.start)) *(.text .text.*) } :code
    . = ALIGN(0x1000);
    .rodata : { *(.rodata .rodata.*) } :constants
    . = ALIGN(0x1000);
    .data : { *(.data .data.*) } :runtime
    .bss : { *(.bss .bss.*) *(COMMON) } :runtime
    /DISCARD/ : { *(.note.GNU-stack) *(.comment) *(.eh_frame) }
}
