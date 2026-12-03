"""Typed machine operations for the R14 structured compiler on Linux x86-64."""
from dataclasses import replace

from data_layout import describe
from data_ownership import is_place, overlaps, place_path
from frontend import array
from structured_semantic import demand


# The abstract locations describe the instruction itself; the emitter owns
# register allocation, scratch space and restoration at the ABI boundary.
INSTRUCTIONS = {
    "cpuid": (["eax:U32","ecx:U32"], ["eax:U32","ebx:U32","ecx:U32","edx:U32"],
              ["rax","rbx","rcx","rdx"], "preserve","none","MachineCpuId"),
    "rdtsc": ([], ["edx:eax:U64"], ["rax","rdx"], "preserve","none","U64"),
    "bswap64": (["rax:U64"], ["rax:U64"], ["rax"], "preserve","none","U64"),
    "add64": (["rax:U64","rcx:U64"], ["rax:U64"], ["rax"], "arithmetic","none","U64"),
    "stmxcsr": ([], ["out:U32"], [], "preserve","output","U32"),
}
BARRIERS = {"compiler":None, "acquire":"lfence", "release":"sfence", "full":"mfence", "device":"mfence"}
DEVICE = {
    "dma.create": (1,["DmaBuffer!","=USize","=USize"]),
    "dma.start": (2,["DmaBuffer!","DmaTicket!"]),
    "dma.ack": (3,["DmaBuffer!","DmaTicket","=U64"]),
    "dma.close": (4,["DmaBuffer!"]),
    "dma.bus": (5,["DmaBuffer","DeviceAddress!"]),
    "dma.read": (6,["DmaBuffer","=USize","U64!"]),
    "dma.write": (7,["DmaBuffer!","=USize","=U64"]),
    "dma.addressEq": (8,["DeviceAddress","DeviceAddress"]),
    "irq.bind": (9,["IrqEndpoint!","handler"]),
    "irq.mask": (10,["IrqEndpoint!","=Bool"]),
    "irq.deliver": (11,["IrqEndpoint!","=U64","=U64","U64!"]),
    "irq.close": (12,["IrqEndpoint!"]),
    "dma.collect": (13,["DmaBuffer!","DmaTicket!"]),
}
STATUS = ("Ok","Busy","Empty","Size","Alignment","Bounds","DeviceOwns","StaleTicket","PinFailed",
          "UnpinFailed","DeviceError","Masked","Limit")


def types():
    result = {t:describe("deviceOwner",8,8,False) for t in ("DmaBuffer","IrqEndpoint")}
    result.update({t:describe("deviceToken",16,8,True) for t in ("DmaTicket","DeviceAddress")})
    result["DeviceStatus"] = describe("sum",8,4,True,variants=[[s,"Unit"] for s in STATUS],
                                      tagBytes=4,payloadOffset=4)
    result["MachineCpuId"] = describe("record",16,4,True,fields=[[s,"U32"] for s in ("eax","ebx","ecx","edx")],
                                      offsets=[0,4,8,12],representation="C")
    return result


def check_handler(body, target):
    demand(isinstance(target,str) and target in body.p.funcs,"InterruptHandlerSignature",target)
    f=body.p.function(target)
    demand(not f.get("typeParams") and not f.get("witnessParams") and f["result"]=="U64" and
           len(f["params"])==2 and all(p[1:]==["U64"] for p in f["params"]) and not f["locals"],
           "InterruptHandlerSignature",target)
    # A bounded, integer-only leaf avoids blocking, faults, FPU state, stack
    # allocations and transitive calls in the architecture entry contract.
    params={p[0] for p in f["params"]}
    nodes=0
    def pure(expr):
        nonlocal nodes
        nodes+=1
        if nodes>31:
            return False
        if type(expr) is int:
            return 0<=expr<1<<64
        if isinstance(expr,str):
            return expr in params
        return (isinstance(expr,list) and len(expr)==3 and isinstance(expr[0],str) and
                expr[0] in ("bit.and","bit.or","xor") and pure(expr[1]) and pure(expr[2]))
    rows=f["body"]
    demand(len(rows)==1 and isinstance(rows[0],list) and len(rows[0])==2 and
           rows[0][0]=="return" and pure(rows[0][1]),"InterruptHandlerEffect",target)


def operator(body,op,args):
    if op=="machine.asm":
        demand(getattr(body,"machine_unsafe",False),"UnsafeMachineRequired",op)
        demand(len(args)==2 and isinstance(args[0],dict) and isinstance(args[1],list),"MachineAsmOperands",op)
        contract,actual=args
        demand(set(contract)=={"arch","op","inputs","outputs","clobbers","flags","memory"} and
               contract["arch"]=="x86_64" and isinstance(contract["op"],str) and
               contract["op"] in INSTRUCTIONS,"MachineAsmContract",contract)
        ins,outs,clobbers,flags,memory,result=INSTRUCTIONS[contract["op"]]
        demand(contract["inputs"]==ins and contract["outputs"]==outs and len(actual)==len(ins),
               "MachineAsmOperands",contract["op"])
        demand(contract["clobbers"]==clobbers,"MachineAsmClobbers",contract["op"])
        demand(contract["flags"]==flags and contract["memory"]==memory,"MachineAsmEffects",contract["op"])
        return ["machine.insn",contract["op"],*[body.expr(a,s.split(":")[-1]) for a,s in zip(actual,ins)]],result
    if op=="machine.barrier":
        demand(len(args)==1 and isinstance(args[0],str) and args[0] in BARRIERS,"MachineBarrier",args)
        return [op,*args],"Unit"
    if op in ("mmio.read","mmio.write"):
        write=op=="mmio.write"
        demand(len(args)==2+write and isinstance(args[0],str),"MmioOperands",args)
        t=body.place(args[0])
        desc=body.p.layout(t)
        demand(desc["kind"]=="reference" and desc["element"] in ("U8","U16","U32","U64"),
               "MmioWidth",t)
        demand(not write or desc["mutable"],"ReadOnlyLoan",args[0])
        facts=body.region_facts(args[0])
        body.verify_access(facts if write else [replace(f,mutable=False) for f in facts])
        demand(not any(body.call_effects(a) for a in args[1:]),"UnstableLoanRange",args[0])
        value=[body.expr(args[2],desc["element"])] if write else []
        return [op,args[0],body.expr(args[1],"U64"),*value],"Unit" if write else desc["element"]
    if op not in DEVICE:
        return None
    code,kinds=DEVICE[op]
    demand(len(args)==len(kinds),"DeviceOperands",op)
    operands=[]
    paths=[]
    for kind,arg in zip(kinds,args):
        if kind=="handler":
            check_handler(body,arg)
            operands.append(["handler",arg])
        elif kind.startswith("="):
            demand(not body.call_effects(arg),"UnstableResourceOperand",arg)
            operands.append(["word",body.expr(arg,kind[1:])])
        else:
            demand(is_place(arg) and body.place(arg)==kind.rstrip("!"),"DeviceOperands",[op,kind,arg])
            path=place_path(arg)
            mut=kind.endswith("!")
            demand(all(not (mut or p_mut) or not overlaps(path,p) for p,p_mut in paths),"BorrowConflict",arg)
            demand(body.guaranteed_alignment(arg)>=body.p.layout(kind.rstrip("!"))["align"],"UnalignedBorrow",arg)
            paths.append((path,mut))
            operands.append(["place",arg])
    return ["machine.device",code,*operands],"Bool" if op=="dma.addressEq" else "DeviceStatus"


class MachineBodyMixin:
    def block(self,rows):
        result=[]
        returns=False
        for row in array(rows):
            if isinstance(row,list) and row[:1]==["unsafe.machine"]:
                demand(len(row)==2,"MachineUnsafeBlock",row)
                old=getattr(self,"machine_unsafe",False)
                self.machine_unsafe=True
                try:
                    checked,done=self.block(row[1])
                finally:
                    self.machine_unsafe=old
                result.append(["unsafe.machine",checked])
            else:
                checked,done=super().block([row])
                result.extend(checked)
            returns=returns or done
        return result,returns

    def call_effects(self,expr):
        result=super().call_effects(expr)
        if isinstance(expr,list) and expr and isinstance(expr[0],str) and expr[0] in DEVICE:
            for kind,arg in zip(DEVICE[expr[0]][1],expr[1:]):
                if kind.endswith("!") and is_place(arg):
                    result.append(place_path(arg))
        return result


class MachineFunctionMixin:
    def statement(self,stmt):
        if stmt[0]=="unsafe.machine":
            self.statements(stmt[1])
        else:
            super().statement(stmt)

    def close_ptr(self,t,reg):
        if t in ("DmaBuffer","IrqEndpoint"):
            self.emit(f"movq {reg},%rdi",f"movl ${4 if t=='DmaBuffer' else 12},%esi","call aura_machine_drop")
        else:
            super().close_ptr(t,reg)


def emit(fn,expr,dest):
    if not isinstance(expr,list):
        return False
    op,*args=expr
    if op=="machine.insn":
        name,*operands=args
        slots=[fn.value(a) for a in operands]
        if name=="cpuid":
            saved=fn.save_ptr("%rbx")
            fn.emit(f"movl {slots[0]}(%rbp),%eax",f"movl {slots[1]}(%rbp),%ecx","cpuid",
                    *[f"movl %{r},{dest+4*i}(%rbp)" for i,r in enumerate(("eax","ebx","ecx","edx"))],
                    f"movq {saved}(%rbp),%rbx")
        elif name=="rdtsc":
            fn.emit("rdtsc",f"movl %eax,{dest}(%rbp)",f"movl %edx,{dest+4}(%rbp)")
        elif name=="stmxcsr":
            fn.emit(f"stmxcsr {dest}(%rbp)")
        else:
            fn.emit(f"movq {slots[0]}(%rbp),%rax")
            if name=="add64":
                fn.emit(f"movq {slots[1]}(%rbp),%rcx","addq %rcx,%rax")
            else:
                fn.emit("bswapq %rax")
            fn.emit(f"movq %rax,{dest}(%rbp)")
    elif op=="machine.barrier":
        if BARRIERS[args[0]]:
            fn.emit(BARRIERS[args[0]])
        fn.emit(f"movb $0,{dest}(%rbp)")
    elif op in ("mmio.read","mmio.write"):
        write=op=="mmio.write"
        value=fn.value(args[2]) if write else None
        t=fn.referent(*args[:2])
        reg,suffix={"U8":("dl","b"),"U16":("dx","w"),"U32":("edx","l"),"U64":("rdx","q")}[t]
        if write:
            fn.emit(f"mov{suffix} {value}(%rbp),%{reg}",f"mov{suffix} %{reg},(%rax)",f"movb $0,{dest}(%rbp)")
        else:
            fn.emit(f"mov{suffix} (%rax),%{reg}",f"mov{suffix} %{reg},{dest}(%rbp)")
    elif op=="machine.device":
        code,*ops=args
        slot=fn.slot(len(ops))
        handler=None
        for i,(kind,v) in enumerate(ops):
            if kind=="place":
                fn.address(v,"%rax")
            elif kind=="word":
                src=fn.value(v)
                fn.emit(f"movq {src}(%rbp),%rax")
            else:
                handler=v
                continue
            fn.emit(f"movq %rax,{slot+8*i}(%rbp)")
        target="aura_machine_device" if handler is None else bind_symbol(handler)
        fn.emit(f"leaq {slot}(%rbp),%rsi",f"movl ${code},%edi",f"call {target}",f"movq %rax,{dest}(%rbp)")
    else:
        return False
    return True


def bind_symbol(handler):
    return "aura_machine_bind_"+handler.encode().hex()


def handlers(plan):
    def walk(tree):
        if isinstance(tree,list):
            if len(tree)==4 and tree[:2]==["machine.device",9]:
                yield tree[-1][1]
            for node in tree:
                yield from walk(node)
    return sorted({name for f in plan["functions"] for name in walk(f["body"])})


def symbols(plan):
    if not uses_devices(plan):
        return set()
    return {"aura_machine_device","aura_machine_drop","aura_machine_finished",*(bind_symbol(h) for h in handlers(plan))}


def uses_devices(plan):
    def used(t):
        desc=plan["types"][t]
        if desc["kind"]=="deviceOwner":
            return True
        if desc["copy"]:
            return False
        children=[ft for _,ft in desc.get("fields",desc.get("variants",[]))]
        if "element" in desc:
            children.append(desc["element"])
        return any(used(ft) for ft in children)
    def device_call(tree):
        return isinstance(tree,list) and (tree[:1]==["machine.device"] or any(device_call(n) for n in tree))
    return any(device_call(f["body"]) or any(used(t) for t in
               [f["result"],*(p[1] for p in f["params"]+f["locals"])]) for f in plan["functions"])


def objects(plan,work,tools):
    if not uses_devices(plan):
        return [],[],{}
    from allocation_link import CC_FLAGS,RUNTIME,command
    from machine_ops_irq import irq_assembly, interrupt_gate
    from publication import file_hash
    source=RUNTIME/"machine_devices.c"
    obj=work/"machine-devices.o"
    command([tools["cc"],*CC_FLAGS,source,"-o",obj],work)
    outputs=[obj]
    sources=[source]
    inspection={}
    registered=handlers(plan)
    if registered:
        asm=work/"machine-interrupt.s"
        asm.write_text(irq_assembly(registered),encoding="ascii")
        shim=work/"machine-interrupt.o"
        command([tools["as"],"--64",asm,"-o",shim],work)
        outputs.append(shim)
        sources.append(asm)
        gate_source=work/"machine-irq-contract.s"
        gate_source.write_text("".join(interrupt_gate(name,64) for name in registered),encoding="ascii")
        gate_obj=work/"machine-irq-contract.o"
        command([tools["as"],"--64",gate_source,"-o",gate_obj],work)
        sources.extend([gate_source,gate_obj])
        inspection={p.name:file_hash(p) for p in (gate_source,gate_obj)}
    return outputs,sources,{"interruptBindings":registered,"inspectionArtifacts":inspection}
