"""AMD64 adapters for the Linux event model and the separately inspected gate."""
from machine_ops import bind_symbol
from structured_backend import asm_name


def irq_assembly(names):
    lines=[".text"]
    for handler in names:
        shim=bind_symbol(handler)
        lines.extend([f".globl {shim}",f".type {shim},@function",shim+":",
                      f"leaq {asm_name(handler)}(%rip),%rdx",
                      "jmp aura_machine_bind",f".size {shim},.-{shim}"])
    lines.append('.section .note.GNU-stack,"",@progbits')
    return "\n".join(lines)+"\n"


def interrupt_gate(handler,vector):
    """Inspection-only object for an installed interrupt gate without an error code."""
    if not 32<=vector<=255:
        raise ValueError("external interrupt vector required")
    regs=("rax","rbx","rcx","rdx","rsi","rdi","rbp","r8","r9","r10","r11","r12","r13","r14","r15")
    gate=f"aura_external_vector_{vector}_{handler.encode().hex()}"
    lines=[".text",f".globl {gate}",f".type {gate},@function",gate+":",
           *["pushq %"+r for r in regs],"cld","movq %rsp,%r12","andq $-16,%rsp","subq $48,%rsp",
           f"movq ${vector},8(%rsp)",f"movq {8*len(regs)}(%r12),%rax","movq %rax,16(%rsp)",
           "leaq 8(%rsp),%rax","movq %rax,24(%rsp)","leaq 16(%rsp),%rax","movq %rax,32(%rsp)",
           "movq %rsp,%rdi","leaq 24(%rsp),%rsi",f"call {asm_name(handler)}",
           "movq (%rsp),%rdi","call aura_platform_irq_ack","movq %r12,%rsp",
           *["popq %"+r for r in reversed(regs)],"iretq",f".size {gate},.-{gate}",
           '.section .note.GNU-stack,"",@progbits']
    return "\n".join(lines)+"\n"
