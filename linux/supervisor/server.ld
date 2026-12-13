/* The private EL0 server: code and constants in the read-execute page at
   0x20000000, and zero-initialized state in the read-write region the
   runner maps at 0x20010000 (serverStateBase in runner/Catalog.swift). */
ENTRY(_start)
MEMORY {
    code (rx) : ORIGIN = 0x20000000, LENGTH = 16K
    state (rw) : ORIGIN = 0x20010000, LENGTH = 128K
}
SECTIONS {
    .text : { KEEP(*(.text.boot)) *(.text .text.*) } > code
    .rodata : { *(.rodata .rodata.*) } > code
    .data : { *(.data .data.*) } > code
    .bss (NOLOAD) : { *(.bss .bss.*) } > state
    /* panic=abort never unwinds. */
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr) }
}
ASSERT(SIZEOF(.data) == 0, "the server's code page is not writable: keep statics zero-initialized")
