ENTRY(_start)
MEMORY { ram (rwx) : ORIGIN = 0x20000000, LENGTH = 32K }
SECTIONS {
    .text : { KEEP(*(.text.boot)) *(.text .text.*) } > ram
    .rodata : { *(.rodata .rodata.*) } > ram
    .data : { *(.data .data.*) } > ram
    .bss (NOLOAD) : { *(.bss .bss.*) } > ram
}
