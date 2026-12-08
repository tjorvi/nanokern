ENTRY(_start)
MEMORY { ram (rwx) : ORIGIN = 0x40008000, LENGTH = 20K }
SECTIONS {
    .text : { KEEP(*(.text.boot)) *(.text .text.*) } > ram
    .rodata : { *(.rodata .rodata.*) } > ram
    .data : { *(.data .data.*) } > ram
    .bss (NOLOAD) : { *(.bss .bss.*) } > ram
}
