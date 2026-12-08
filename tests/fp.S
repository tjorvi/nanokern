// Called from soft-float Rust. The spinner competes with each fresh child.
    .arch_extension simd
    .text
    .global fp_spin
fp_spin:
1:
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    movi v\n\().16b, #255
    .endr
    msr fpcr, xzr
    msr fpsr, xzr
    b 1b

    .global fp_check
fp_check:
    // Check both lanes on first entry, including after process-slot reuse.
    mrs x1, fpcr
    mrs x2, fpsr
    orr x1, x1, x2
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    umov x2, v\n\().d[0]
    orr x1, x1, x2
    umov x2, v\n\().d[1]
    orr x1, x1, x2
    mov x2, #(1 + \n)
    ins v\n\().d[0], x2
    mvn x2, x2
    ins v\n\().d[1], x2
    .endr
    cbnz x1, failed
    mov x3, #(1 << 24)      // FPCR.FZ
    mov x4, #(1 << 27)      // FPSR.QC
    msr fpcr, x3
    msr fpsr, x4
2:  subs x0, x0, #1         // Keep values live across timer preemptions.
    b.ne 2b
    mrs x1, fpcr
    cmp x1, x3
    b.ne failed
    mrs x1, fpsr
    cmp x1, x4
    b.ne failed
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    umov x1, v\n\().d[0]
    cmp x1, #(1 + \n)
    b.ne failed
    umov x1, v\n\().d[1]
    cmn x1, #(2 + \n)
    b.ne failed
    .endr
    mov x0, #0
    ret
failed:
    mov x0, #1
    ret
