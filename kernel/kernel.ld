ENTRY(_start)
MEMORY {
    ram (rwx) : ORIGIN = 0x40000000, LENGTH = 32K
    data (rw) : ORIGIN = 0x4001C000, LENGTH = 16K  /* Zeroed RAM after the console page */
}
SECTIONS {
    .text : { KEEP(*(.text.boot)) *(.text .text.*) } > ram
    .rodata : { *(.rodata .rodata.*) } > ram
    .data : { *(.data .data.*) } > ram
    .bss (NOLOAD) : { *(.bss .bss.*) } > data
    __stack_top = 0x40018000;  /* 16 KiB EL1 stack page below the console page */
    __log_buffer = __stack_top;
    __profile = 0x40020000;  /* Call latency histograms the runner reads (kernel/profile.rs) */
}
