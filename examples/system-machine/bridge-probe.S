/* Entry RSP alignment, and preserved integer registers across a nested call to AURA. */
.text
.globl owner_stack
.type owner_stack,@function
owner_stack:
  movq %rsp,%rax
  andl $15,%eax
  ret
.size owner_stack,.-owner_stack

.globl owner_break
.type owner_break,@function
owner_break:
  xorq $1,%r12
  xorl %eax,%eax
  ret
.size owner_break,.-owner_break

.hidden bridge_saved_probe
.globl bridge_saved_probe
.type bridge_saved_probe,@function
bridge_saved_probe:
  pushq %rbx
  pushq %rbp
  pushq %r12
  pushq %r13
  pushq %r14
  pushq %r15
  subq $8,%rsp
  movl $91,%ebx
  movl $92,%ebp
  movl $93,%r12d
  movl $94,%r13d
  movl $95,%r14d
  movl $96,%r15d
  movl $11,%edi
  movl $12,%esi
  call bridge_swap
  cmpq $13,%rax
  jne 1f
  cmpq $11,%rdx
  jne 1f
  cmpq $91,%rbx
  jne 1f
  cmpq $92,%rbp
  jne 1f
  cmpq $93,%r12
  jne 1f
  cmpq $94,%r13
  jne 1f
  cmpq $95,%r14
  jne 1f
  cmpq $96,%r15
  sete %al
  movzbq %al,%rax
  jmp 2f
1: xorl %eax,%eax
2: addq $8,%rsp
  popq %r15
  popq %r14
  popq %r13
  popq %r12
  popq %rbp
  popq %rbx
  ret
.size bridge_saved_probe,.-bridge_saved_probe
.section .note.GNU-stack,"",@progbits
