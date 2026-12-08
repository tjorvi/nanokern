ENTRY(_start)
PHDRS { image PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    . = 0x40008000;
    .text : { *(.text*) } :image
    .rodata : { *(.rodata*) } :image
    . = ALIGN(4096);
    .data : { *(.data*) } :data
    .bss : { *(.bss*) } :data
}
