PHDRS {
    load PT_LOAD FILEHDR PHDRS FLAGS(5);
    dynamic PT_DYNAMIC FLAGS(4);
}
SECTIONS {
    . = SIZEOF_HEADERS;
    .rela.dyn : { *(.rela.dyn) } :load
    ASSERT(SIZEOF(.rela.dyn) == 0, "vDSO must need no runtime relocations")
    .hash : { *(.hash) } :load
    .dynsym : { *(.dynsym) }
    .dynstr : { *(.dynstr) }
    .gnu.version : { *(.gnu.version) }
    .gnu.version_d : { *(.gnu.version_d) }
    .dynamic : { *(.dynamic) } :load :dynamic
    .rodata : { *(.rodata*) } :load
    .text : { *(.text*) }
    /* Fixed offsets used by linux/service/process/loader.py
       and linux/supervisor/load.rs. */
    .sigreturn 0x1000 : { *(.sigreturn) }
    .clock 0x1010 : {
        timer_offset = .;
        QUAD(0)
        realtime_offset_ns = .;
        QUAD(0)
    }
}
VERSION {
    LINUX_2.6.39 {
        global: __kernel_clock_gettime; __kernel_gettimeofday; __kernel_rt_sigreturn;
        local: *;
    };
}
