.section .text
.global _start
_start:
    mov x0, #1          // stdout
    adr x1, greeting
    mov x2, #6
    mov w8, #64         // Linux write
    svc #0
    cmp x0, #6
    mov x0, #42
    mov x1, #1
    csel x0, x0, x1, eq
    mov w8, #93         // Linux exit
    svc #0
.section .rodata
greeting: .ascii "hello\n"
