ENTRY(_start)
PHDRS { image PT_LOAD FLAGS(5); }
SECTIONS {
    . = 0x40008000;
    .text : { *(.text*) } :image
    .rodata : { *(.rodata*) } :image
    .bss : { *(.bss*) } :image
}
