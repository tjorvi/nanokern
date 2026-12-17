/* A .nano app with more room than guest/app.ld gives. */
ENTRY(_start)
PHDRS {
    entry PT_LOAD FLAGS(5);
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x20000000;
    .entry : { KEEP(*(.text.boot)) } :entry
    /* Past the native stack. */
    . = 0x20010000;
    .text : { *(.text .text.*) } :text
    .rodata : { *(.rodata .rodata.*) } :text
    . = ALIGN(16384);
    .data : { *(.data .data.* .got .got.*) } :data
    .bss (NOLOAD) : { *(.bss .bss.* COMMON) } :data
    /DISCARD/ : { *(.eh_frame*) }
}
