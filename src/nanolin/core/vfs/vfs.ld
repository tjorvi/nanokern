ENTRY(worker_start)
PHDRS {
    entry PT_LOAD FLAGS(5);
    replies PT_LOAD FLAGS(6);
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x20000000;
    .entry : { KEEP(*(.worker_start)) } :entry
    /* Completion operations a server's reply carries (guest/server.rs). */
    . = 0x20004000;
    .replies (NOLOAD) : { . += 16384; } :replies
    /* Leave the native stack alone. The VFS gets its own deeper stack. */
    . = 0x20010000;
    .text : { *(.text .text.*) } :text
    .rodata : { *(.rodata .rodata.*) } :text
    . = ALIGN(16384);
    .data : { *(.data .data.* .got .got.*) } :data
    .bss (NOLOAD) : {
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        /* The VFS builds its table of sockets here before it moves it. */
        . += 1048576;
        stack_top = .;
    } :data
    /DISCARD/ : { *(.eh_frame*) }
}
