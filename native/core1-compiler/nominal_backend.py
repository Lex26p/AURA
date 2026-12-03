"""Lower checked descriptor access to the existing Linux region authority."""
from region_platform import STATUS


def generation(fn,bank_ptr):
    result=fn.slot(1)
    fn.emit(f"leaq {result}(%rbp),%rdi","movl $12,%esi",
            f"leaq {bank_ptr}(%rbp),%rdx","call aura_region_op")
    return result


def cell(fn,base,index,desc):
    fn.emit(f"movq {index}(%rbp),%rax",f"movabsq ${desc['capacity']},%r11",
            "cmpq %r11,%rax",f"jae {fn.trap}")
    fn.scale(desc["element"],"%rax")
    fn.emit(f"movabsq ${desc['offsets'][1]},%r11","addq %r11,%rax",f"addq {base}(%rbp),%rax")
    return fn.save_ptr("%rax")


def emit(fn,expr,dest):
    if not isinstance(expr,list) or expr[0] not in ("bank.new","bank.link","bank.get","bank.swap","link.status"):
        return False
    op,place,arg,*rest=expr
    if op=="bank.new":
        owner=fn.value(arg)
        fn.zero(dest,fn.words(place))
        fn.emit(f"movq {owner}(%rbp),%rax","testq %rax,%rax",f"jz {fn.trap}",f"movq %rax,{dest}(%rbp)")
        return True
    key=fn.value(arg)
    replacement=fn.value(rest[0]) if op=="bank.swap" else None
    desc=fn.types[fn.address(place,"%rdi")]
    base=fn.save_ptr("%rdi")
    epoch=generation(fn,base)
    if op in ("bank.link","bank.swap"):
        fn.emit(f"cmpq $0,{epoch}(%rbp)",f"je {fn.trap}")
        address=cell(fn,base,key,desc)
        if op=="bank.link":
            fn.emit(f"movq {base}(%rbp),%rax","movq (%rax),%rax",f"movq %rax,{dest}(%rbp)",
                    f"movq {epoch}(%rbp),%rax",f"movq %rax,{dest+8}(%rbp)",
                    f"movq {key}(%rbp),%rax",f"movq %rax,{dest+16}(%rbp)")
        else:
            fn.emit(f"movq {address}(%rbp),%rsi")
            fn.transfer_identity(desc["element"],"%rsi")
            fn.emit(f"movq {address}(%rbp),%rsi")
            fn.emit_copy_to_slot(desc["element"],dest)
            fn.addr_slot(replacement,"%rsi")
            fn.emit(f"movq {address}(%rbp),%rdi")
            fn.copy_type(desc["element"])
        return True
    end=fn.label()
    tests=[("Null",f"cmpq $0,{key}(%rbp)","je"),
           ("Origin",f"cmpq {key}(%rbp),%rcx","jne"),
           ("Stale",f"cmpq $0,{epoch}(%rbp)","je"),
           ("Stale",f"cmpq {key+8}(%rbp),%rax","jne"),
           ("Bounds",f"cmpq %r11,{key+16}(%rbp)","jae")]
    fn.emit(f"movq {base}(%rbp),%rcx","movq (%rcx),%rcx",f"movq {epoch}(%rbp),%rax",
            f"movabsq ${desc['capacity']},%r11")
    for reason,instruction,jump in tests:
        if op=="link.status":
            fn.emit(f"movq ${STATUS.index(reason)},{dest}(%rbp)")
        fn.emit(instruction,f"{jump} {end if op=='link.status' else fn.trap}")
    if op=="link.status":
        fn.emit(f"movq $0,{dest}(%rbp)",end+":")
    else:
        address=cell(fn,base,key+16,desc)
        fn.emit(f"movq {address}(%rbp),%rsi")
        fn.emit_copy_to_slot(desc["element"],dest)
    return True
