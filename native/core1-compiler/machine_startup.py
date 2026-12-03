"""Emit the Linux process entry and explicitly declared static U64 objects."""
from machine_profile import startup_symbol


def entry(plan, default):
    contract = plan["startup"]
    if not contract:
        return default
    symbol = contract["symbol"]
    i = default.index("_start:")
    return [*default[:i],".globl "+symbol,".type "+symbol+",@function",symbol+":",
            "_start:","movq %rsp,%rdi","andq $-16,%rsp","call aura_machine_start_capture",*default[i+1:],
            f".size {symbol},.-{symbol}"]


def symbols(contract):
    if not contract:
        return set()
    names = {"aura_machine_start_capture",startup_symbol("start.argc",[]),startup_symbol("start.alignment",[])}
    for ident,(section,_) in contract["statics"].items():
        names.add(startup_symbol("static.read",[ident]))
        if section!="rodata":
            names.add(startup_symbol("static.write",[ident]))
    return names


def assembly(contract):
    code = [".bss",".balign 8",".Largc: .zero 8",".Lalignment: .zero 8",".text"]
    def function(symbol,instructions):
        code.extend([".globl "+symbol,".type "+symbol+",@function",symbol+":",*instructions,
                     "ret",".size "+symbol+",.-"+symbol])
    function("aura_machine_start_capture",["movq (%rdi),%rax","movq %rax,.Largc(%rip)",
                                          "andq $15,%rdi","movq %rdi,.Lalignment(%rip)"])
    for field in ("argc","alignment"):
        function(startup_symbol("start."+field,[]),[f"movq .L{field}(%rip),%rax"])
    for ident,(section,value) in contract["statics"].items():
        name="aura_static_"+ident.encode().hex()
        code.extend([".section ."+section,".balign 8",".type "+name+",@object",".size "+name+",8",
                     name+":",".zero 8" if section=="bss" else ".quad "+str(value),".text"])
        function(startup_symbol("static.read",[ident]),[f"movq {name}(%rip),%rax"])
        if section!="rodata":
            function(startup_symbol("static.write",[ident]),[f"movq %rdi,{name}(%rip)","xorl %eax,%eax"])
    return "\n".join([*code,'.section .note.GNU-stack,"",@progbits',""]).encode("ascii")
