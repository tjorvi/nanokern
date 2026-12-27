/* The private EL0 server, a native static ELF (runner/Catalog.swift's
   nativeELF loads it). The kernel enters at 0x20000000 with the native
   stack page at 0x20008000, so only the entry point lives in the first
   page. The completion page follows it, then the zero-initialized state,
   then the rest of the code, which can grow up to the device pages at
   0x30000000. */
ENTRY(_start)
PHDRS {
    entry PT_LOAD FLAGS(5);
    replies PT_LOAD FLAGS(6);
    state PT_LOAD FLAGS(6);
    text PT_LOAD FLAGS(5);
    windows PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x20000000;
    .entry : { KEEP(*(.text.boot)) } :entry
    /* Completion operations (guest/server.rs). */
    . = 0x20004000;
    .replies (NOLOAD) : { . += 16384; } :replies
    . = 0x20010000;
    .data : { *(.data .data.*) } :state
    .bss (NOLOAD) : { *(.bss .bss.* COMMON) . = ALIGN(16384); } :state
    . = ALIGN(16384);
    .text : { *(.text .text.*) } :text
    .rodata : { *(.rodata .rodata.*) } :text
    /* Sparse bounds for service requests, separate from ordinary state. */
    . = ALIGN(16384);
    .windows (NOLOAD) : { *(.windows) } :windows
    /* panic=abort never unwinds. */
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr) }
}
ASSERT(SIZEOF(.entry) <= 16384, "the server's entry must fit its first page")
ASSERT(ADDR(.windows) + SIZEOF(.windows) <= 0x30000000, "the server reaches the device pages")
