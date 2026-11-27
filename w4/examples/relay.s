# AURA MIR/1 sha256:281ab943e98d1e74636b38d170521de9b461cd9dcc7eec3967b6eb536c98cd5a
# OIR sha256:040ddd40304ebe2201225ae2aed7bc64001a26238ce49913eb9a6f6a4460e289
# revision sha256:fda2e7be98e9307f195f5f66ee2d6637fc87c950021398e4136dae79471d3dea
.intel_syntax noprefix
.text
.globl aura_f_72656c6179_617070_72656c6179
.type aura_f_72656c6179_617070_72656c6179, @function
aura_f_72656c6179_617070_72656c6179:
.Laura_f_72656c6179_617070_72656c6179_0:
    push rbp
    mov rbp, rsp
    sub rsp, 16
    mov QWORD PTR [rbp-8], rbx
    mov rax, rdi
    mov rbx, rax
    jmp .Laura_f_72656c6179_617070_72656c6179_1
.Laura_f_72656c6179_617070_72656c6179_1:
    mov rdi, rbx
    call aura_f_72656c6179_73656e736f72_746f756368
    mov ebx, eax
    mov eax, ebx
    jmp .Laura_f_72656c6179_617070_72656c6179_2
.Laura_f_72656c6179_617070_72656c6179_2:
    mov rbx, QWORD PTR [rbp-8]
    mov rsp, rbp
    pop rbp
    ret
.size aura_f_72656c6179_617070_72656c6179, .-aura_f_72656c6179_617070_72656c6179
.globl aura_f_72656c6179_617070_72756e
.type aura_f_72656c6179_617070_72756e, @function
aura_f_72656c6179_617070_72756e:
.Laura_f_72656c6179_617070_72756e_0:
    push rbp
    mov rbp, rsp
    sub rsp, 16
    mov QWORD PTR [rbp-8], rbx
    mov rax, rdi
    mov rbx, rax
    jmp .Laura_f_72656c6179_617070_72756e_1
.Laura_f_72656c6179_617070_72756e_1:
    mov rdi, rbx
    call aura_f_72656c6179_617070_72656c6179
    mov ebx, eax
    mov eax, ebx
    jmp .Laura_f_72656c6179_617070_72756e_2
.Laura_f_72656c6179_617070_72756e_2:
    mov rbx, QWORD PTR [rbp-8]
    mov rsp, rbp
    pop rbp
    ret
.size aura_f_72656c6179_617070_72756e, .-aura_f_72656c6179_617070_72756e
.globl aura_f_72656c6179_73656e736f72_746f756368
.type aura_f_72656c6179_73656e736f72_746f756368, @function
aura_f_72656c6179_73656e736f72_746f756368:
.Laura_f_72656c6179_73656e736f72_746f756368_0:
    push rbp
    mov rbp, rsp
    sub rsp, 16
    mov QWORD PTR [rbp-16], r12
    mov QWORD PTR [rbp-8], rbx
    mov rax, rdi
    mov rbx, rax
    jmp .Laura_f_72656c6179_73656e736f72_746f756368_1
.Laura_f_72656c6179_73656e736f72_746f756368_1:
    mov r10, rbx
    movzx eax, BYTE PTR [r10]
    mov r12d, eax
    mov r10, rbx
    mov eax, 17
    mov BYTE PTR [r10], al
    mov r10, rbx
    movzx eax, BYTE PTR [r10]
    mov ebx, eax
    mov eax, ebx
    jmp .Laura_f_72656c6179_73656e736f72_746f756368_2
.Laura_f_72656c6179_73656e736f72_746f756368_2:
    mov r12, QWORD PTR [rbp-16]
    mov rbx, QWORD PTR [rbp-8]
    mov rsp, rbp
    pop rbp
    ret
.size aura_f_72656c6179_73656e736f72_746f756368, .-aura_f_72656c6179_73656e736f72_746f756368
.section .note.GNU-stack,"",@progbits
