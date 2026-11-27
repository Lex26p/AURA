/* Linux x86-64 host boundary: read stdin, write stdout and exit. */
.intel_syntax noprefix
.section .text.start,"ax",@progbits
.globl _start
.type _start,@function
_start:
    xor ebp, ebp
    and rsp, -16
    cld
    call worker_main
    movzx edi, al
    mov eax, 60
    syscall
.size _start, .-_start

.text
.globl aura_read
.type aura_read,@function
aura_read:
    mov rdx, rsi
    mov rsi, rdi
    xor edi, edi
    xor eax, eax
    syscall
    ret
.size aura_read, .-aura_read

.globl aura_write
.type aura_write,@function
aura_write:
    mov rdx, rsi
    mov rsi, rdi
    mov edi, 1
    mov eax, 1
    syscall
    ret
.size aura_write, .-aura_write
.section .note.GNU-stack,"",@progbits
