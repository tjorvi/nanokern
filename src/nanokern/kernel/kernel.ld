ENTRY(_start)
MEMORY {
    ram (rwx) : ORIGIN = 0x40000000, LENGTH = 512K
    data (rw) : ORIGIN = 0x40088000, LENGTH = 32K  /* Zeroed RAM after the console page */
}
SECTIONS {
    .text : { KEEP(*(.text.boot)) *(.text .text.*) } > ram
    .rodata : { *(.rodata .rodata.*) } > ram
    .data : { *(.data .data.*) } > ram
    __image_end = .;  /* EL1 may execute only below this (kernel/machine/memory.rs) */
    .bss (NOLOAD) : { *(.bss .bss.*) } > data
    __stack_top = 0x40084000;  /* Legacy symbol; per-vCPU stacks live at __stacks_base */
    __log_buffer = __stack_top;
    __profile = 0x40090000;  /* Call latency histograms the runner reads (kernel/chain/profile.rs) */
    __metrics = 0x400D8000;  /* 64 KiB of the kernel's metrics (kernel/sched/accounts.rs) */
    __accounts = 0x400E8000; /* 32 KiB: which counter is each thread group's (the same) */
    __capacity = 0x400F0000; /* One aligned demand sample for an optional VM coordinator */
    __stacks_base = 0x40140000; /* 16 x 16 KiB per-vCPU EL1 stacks (above shared kernel page tables) */
    __notices = 0x40180000; /* 320 KiB: notices waiting for the EL0 servers (kernel/chain/server.rs) */
    __answers = 0x401D0000; /* 128 KiB: what a server lets the kernel answer (kernel/chain/answers.rs) */
}
