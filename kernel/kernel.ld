ENTRY(_start)
MEMORY { ram (rwx) : ORIGIN = 0x40000000, LENGTH = 32K }
SECTIONS {
    .text : { KEEP(*(.text.boot)) *(.text .text.*) } > ram
    .rodata : { *(.rodata .rodata.*) } > ram
    .data : { *(.data .data.*) } > ram
    .bss (NOLOAD) : { *(.bss .bss.*) } > ram
    __stack_top = 0x40018000;  /* 16 KiB EL1 stack page below the console page */
    __log_buffer = __stack_top;
}
