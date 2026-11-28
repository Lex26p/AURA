/* Owner-selected layout for the AURA sectionEntry application. */
SECTIONS {
    .aura.info ALIGN(16) : { KEEP(*(.aura.r7.input)) }
} INSERT BEFORE .rodata;
