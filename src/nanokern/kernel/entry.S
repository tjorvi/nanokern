// The runner starts the vCPU in EL1h (kernel mode using SP_EL1) with the PC
// at the first byte of kernel.bin. kernel.ld puts this executable section
// first. Export _start so the linker can also name it as the entry point.
    .section .text.boot,"ax"
    .global _start
_start:
    mrs x1, mpidr_el1       // x1 = cpu_id (Aff0), preserving x0 = num_cpus from runner.
    and x1, x1, #0xff
    add x9, x1, #1
    lsl x9, x9, #14         // 16 KiB EL1 stack per vCPU.
    ldr x10, =__stacks_base
    add sp, x10, x9         // Give Rust a 16-byte-aligned, downward-growing per-vCPU stack.
    adr x9, vectors         // Compute the vector table's address relative to this instruction.
    msr vbar_el1, x9        // Tell the CPU where to branch on exceptions taken to EL1.
    isb                     // Synchronize the instruction stream so the new vector base applies.
    mov x9, #2              // EL0VCTEN: expose the virtual counter and frequency only.
    msr cntkctl_el1, x9
    mov x9, #(3 << 20)      // FPEN: allow FP and Advanced SIMD in EL0 and EL1.
    msr cpacr_el1, x9
    isb
    bl kernel               // Branch and link to Rust (x0 = num_cpus, x1 = cpu_id, x2 = redistributor, x3 = CPU control enabled).
    b .                     // Safety loop if the diverging kernel function ever returns.

// AArch64 requires a 2 KiB-aligned table with sixteen 128-byte slots.
// Hardware picks a slot by exception origin and kind. Each slot here holds
// one branch. The assembler repeats and pads the slots when building the image.
    .balign 2048
vectors:
    .rept 5
    b bad_exception
    .balign 128
    .endr
    b idle_irq              // Slot 5: IRQ from EL1h, only enabled while idle.
    .balign 128
    .rept 2
    b bad_exception
    .balign 128
    .endr
    b user_sync             // Slot 8, offset 0x400. Synchronous exception from AArch64 EL0.
    .balign 128
    b user_irq              // Slot 9, offset 0x480. Timer IRQ from AArch64 EL0.
    .balign 128
    .rept 6
    b bad_exception
    .balign 128
    .endr

// An IRQ can arrive between unmasking and WFI. Return past the wait in
// either case, with IRQs masked again before Rust touches the scheduler.
idle_until_irq:
    msr daifclr, #2
1:  wfi
    b 1b
idle_irq:
    adr x9, idle_return
    msr elr_el1, x9
    mrs x9, spsr_el1
    orr x9, x9, #0x80
    msr spsr_el1, x9
    eret
idle_return:
    ret

// Save scratch registers before using them to distinguish the two vectors.
user_sync:
    sub sp, sp, #288
    stp x0, x1, [sp, #0]
    mrs x1, esr_el1
    b save_user
user_irq:
    sub sp, sp, #288
    stp x0, x1, [sp, #0]
    mov x1, #-1             // IRQ sentinel, outside the ESR encoding.
save_user:
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    mrs x9, sp_el0
    stp x30, x9, [sp, #240]
    mrs x9, elr_el1
    mrs x10, spsr_el1
    stp x9, x10, [sp, #256]
    mrs x9, tpidr_el0
    str x9, [sp, #272]
    clrex
    mov x0, sp
    bl dispatch
    mov x0, sp
    add sp, sp, #288

enter_user:
    mov x30, x0
    ldr x9, [x30, #272]
    msr tpidr_el0, x9
    ldp x9, x10, [x30, #256]
    msr elr_el1, x9
    msr spsr_el1, x10
    ldr x9, [x30, #248]
    msr sp_el0, x9
    ldp x0, x1, [x30, #0]
    ldp x2, x3, [x30, #16]
    ldp x4, x5, [x30, #32]
    ldp x6, x7, [x30, #48]
    ldp x8, x9, [x30, #64]
    ldp x10, x11, [x30, #80]
    ldp x12, x13, [x30, #96]
    ldp x14, x15, [x30, #112]
    ldp x16, x17, [x30, #128]
    ldp x18, x19, [x30, #144]
    ldp x20, x21, [x30, #160]
    ldp x22, x23, [x30, #176]
    ldp x24, x25, [x30, #192]
    ldp x26, x27, [x30, #208]
    ldp x28, x29, [x30, #224]
    ldr x30, [x30, #240]
    eret

bad_exception:
    // The stack or accounting state may itself have caused the exception.
    // Preserve the first fault without entering Rust or touching guest RAM.
    mrs x0, elr_el1
    mrs x1, esr_el1
    mrs x2, far_el1
    mov x3, sp
    mov x4, #0x70000000
    str x0, [x4, #0x48]
    b .

// Rust is built with the soft-float ABI. Only these routines use FP in EL1.
    .arch_extension simd

save_fp:
    stp q0, q1, [x0, #0]
    stp q2, q3, [x0, #32]
    stp q4, q5, [x0, #64]
    stp q6, q7, [x0, #96]
    stp q8, q9, [x0, #128]
    stp q10, q11, [x0, #160]
    stp q12, q13, [x0, #192]
    stp q14, q15, [x0, #224]
    stp q16, q17, [x0, #256]
    stp q18, q19, [x0, #288]
    stp q20, q21, [x0, #320]
    stp q22, q23, [x0, #352]
    stp q24, q25, [x0, #384]
    stp q26, q27, [x0, #416]
    stp q28, q29, [x0, #448]
    stp q30, q31, [x0, #480]
    mrs x1, fpcr
    mrs x2, fpsr
    add x0, x0, #512
    stp x1, x2, [x0]
    ret

restore_fp:
    ldp q0, q1, [x0, #0]
    ldp q2, q3, [x0, #32]
    ldp q4, q5, [x0, #64]
    ldp q6, q7, [x0, #96]
    ldp q8, q9, [x0, #128]
    ldp q10, q11, [x0, #160]
    ldp q12, q13, [x0, #192]
    ldp q14, q15, [x0, #224]
    ldp q16, q17, [x0, #256]
    ldp q18, q19, [x0, #288]
    ldp q20, q21, [x0, #320]
    ldp q22, q23, [x0, #352]
    ldp q24, q25, [x0, #384]
    ldp q26, q27, [x0, #416]
    ldp q28, q29, [x0, #448]
    ldp q30, q31, [x0, #480]
    add x0, x0, #512
    ldp x1, x2, [x0]
    msr fpcr, x1
    msr fpsr, x2
    ret
