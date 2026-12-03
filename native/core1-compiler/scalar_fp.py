"""Typed scalar-fp/1 operations and their SSE2 lowering on Linux x86-64."""
from data_layout import INTEGERS, describe
from structured_semantic import demand


FLOATS = {"F32": ("ss", "U32"), "F64": ("sd", "U64")}
MATH = {"fp.add":"add", "fp.sub":"sub", "fp.mul":"mul", "fp.div":"div"}
COMPARE = {"fp.eq":"e", "fp.ne":"ne", "fp.lt":"b", "fp.le":"be", "fp.gt":"a", "fp.ge":"ae"}


def lower(sir):
    """Lower typed SIR occurrences to rounding operations, then to SSE2 selections."""
    from publication import canonical, digest
    rows={}
    for function in sir["functions"]:
        for op in function["operations"]:
            if op["opcode"].startswith("fp."):
                rows[op["id"]]={"op":op["opcode"],"inputs":[v["type"] for v in op["inputs"]],
                                "result":op["result"],"round":"nearest-even","unordered":"IEEE"}
    oir={"format":"AURA.Core1.ScalarOIR/1","source":digest(canonical(sir)),"operations":rows}
    machine={}
    for site,row in rows.items():
        op=row["op"]
        source=row["inputs"][0]
        suffix=FLOATS.get(source,FLOATS.get(row["result"],("",None)))[0]
        machine[site]={"op":op,"input":source,"result":row["result"],"suffix":suffix,
                       "instruction":MATH[op]+suffix if op in MATH else
                                     "ucomi"+suffix if op in COMPARE else op[3:],
                       "environment":"preserve-bits" if op in ("fp.bits","fp.fromBits") else "MXCSR:0x1f80"}
    mir={"format":"AURA.Core1.ScalarMIR/1","source":digest(canonical(oir)),"operations":machine}
    return oir,mir


def register(program):
    for name, (_, word) in FLOATS.items():
        width = INTEGERS[word][0] // 8
        program.types[name] = describe("scalar", width, width, True, bits=width*8, floating=True)
    for name in INTEGERS:
        result = "FpTo"+name
        program.decls[result] = {"id":result,"variants":[["Value",name],["Invalid","Unit"]]}


def operator(body, op, args):
    demand(body.p.scalar_fp, "MissingCapability", "scalar-fp/1")
    if op in MATH or op in COMPARE:
        demand(len(args)==2,"FloatingArity",op)
        left, typ = body.expression(args[0])
        demand(typ in FLOATS,"ExpectedFloat",typ)
        right = body.expr(args[1],typ)
        return [op,left,right], "Bool" if op in COMPARE else typ
    if op=="fp.bits":
        demand(len(args)==1,"FloatingArity",op)
        arg, typ = body.expression(args[0])
        demand(typ in FLOATS,"ExpectedFloat",typ)
        return [op,arg],FLOATS[typ][1]
    demand(op in ("fp.fromBits","fp.convert","fp.toInt") and len(args)==2,"FloatingOperation",op)
    target,raw = args
    demand(isinstance(target,str),"FloatingConversion",target)
    arg,typ = body.expression(raw)
    if op=="fp.fromBits":
        demand(target in FLOATS and typ==FLOATS[target][1],"FloatingBitWidth",[typ,target])
    elif op=="fp.convert":
        demand(target in FLOATS and (typ in FLOATS or typ in INTEGERS),"FloatingConversion",[typ,target])
    else:
        demand(target in INTEGERS and typ in FLOATS,"FloatingConversion",[typ,target])
    return [op,target,arg], "FpTo"+target if op=="fp.toInt" else target


def power_constant(fn, typ, exponent, reg):
    """An exactly representable power of two, independent of host arithmetic."""
    frac,bias,transfer = (23,127,"movd") if typ=="F32" else (52,1023,"movq")
    fn.emit(f"movabsq ${(exponent+bias)<<frac},%rax",f"{transfer} {'%eax' if typ=='F32' else '%rax'},{reg}")


def checked_integer(fn, source, target, dest):
    # cvtt returns the indefinite signed minimum on failure. Qualify the one
    # valid minimum by comparing its floating representation before conversion.
    suffix=FLOATS[source][0]
    bits,signed=INTEGERS[target]
    bad,done=fn.label(),fn.label()
    fn.zero(dest,fn.words("FpTo"+target))
    fn.emit(f"ucomi{suffix} %xmm0,%xmm0",f"jp {bad}")
    if bits==64 and not signed:
        low,store=fn.label(),fn.label()
        power_constant(fn,source,64,"%xmm1")
        fn.emit(f"ucomi{suffix} %xmm1,%xmm0",f"jae {bad}")
        power_constant(fn,source,63,"%xmm1")
        fn.emit(f"ucomi{suffix} %xmm1,%xmm0",f"jb {low}",f"sub{suffix} %xmm1,%xmm0",
                f"cvtt{suffix}2siq %xmm0,%rax","btsq $63,%rax",f"jmp {store}",low+":",
                f"cvtt{suffix}2siq %xmm0,%rax","testq %rax,%rax",f"js {bad}",store+":")
    else:
        fn.emit(f"cvtt{suffix}2siq %xmm0,%rax")
        if bits==64:
            valid=fn.label()
            minimum=0xdf000000 if source=="F32" else 0xc3e0000000000000
            fn.emit("movabsq $0x8000000000000000,%rcx","cmpq %rcx,%rax",f"jne {valid}",
                    f"movabsq ${minimum},%rcx",
                    "movd %ecx,%xmm1" if source=="F32" else "movq %rcx,%xmm1",
                    f"ucomi{suffix} %xmm1,%xmm0",f"jne {bad}",valid+":")
        else:
            low=-(1<<(bits-1)) if signed else 0
            high=(1<<(bits-int(signed)))-1
            fn.emit(f"movabsq ${low},%rcx","cmpq %rcx,%rax",f"jl {bad}",
                    f"movabsq ${high},%rcx","cmpq %rcx,%rax",f"jg {bad}")
    fn.store_rax(target,dest+fn.types["FpTo"+target]["payloadOffset"])
    fn.emit(f"jmp {done}",bad+":",f"movl $1,{dest}(%rbp)",done+":")


def emit(fn, expr, dest):
    raw,*args=expr
    row=fn.scalar_instructions[fn.owner["id"]]
    op=row["op"]
    demand(raw==op and fn.type_of(expr)==row["result"],"FloatingMIRIdentity",fn.owner["id"])
    if op in ("fp.fromBits","fp.bits"):
        slot=fn.value(args[-1])
        fn.load_rax(fn.type_of(args[-1]),slot)
        fn.store_rax(fn.type_of(expr),dest)
        return
    operands=args if op in MATH or op in COMPARE else args[1:]
    slots=[fn.value(v) for v in operands]
    source=row["input"]
    demand(fn.type_of(operands[0])==source,"FloatingMIRIdentity",fn.owner["id"])
    result=fn.type_of(expr)
    old=fn.slot(1)
    env=fn.slot(1)
    fn.emit(f"stmxcsr {old}(%rbp)",f"movl $8064,{env}(%rbp)",f"ldmxcsr {env}(%rbp)")
    if source in FLOATS:
        suffix=FLOATS[source][0]
        fn.emit(f"mov{suffix} {slots[0]}(%rbp),%xmm0")
    if op in MATH:
        fn.emit(f"{row['instruction']} {slots[1]}(%rbp),%xmm0")
    elif op in COMPARE:
        fn.emit(f"{row['instruction']} {slots[1]}(%rbp),%xmm0","set"+COMPARE[op]+" %al",
                "setp %cl" if op=="fp.ne" else "setnp %cl",
                "orb %cl,%al" if op=="fp.ne" else "andb %cl,%al",f"movb %al,{dest}(%rbp)")
    elif op=="fp.toInt":
        checked_integer(fn,source,args[0],dest)
    elif source in FLOATS:
        if source!=result:
            fn.emit(f"cvt{suffix}2{FLOATS[result][0]} %xmm0,%xmm0")
    else:
        suffix=FLOATS[result][0]
        fn.load_rax(source,slots[0])
        if INTEGERS[source]==(64,False):
            normal,done=fn.label(),fn.label()
            fn.emit("testq %rax,%rax",f"jns {normal}","movq %rax,%rcx","shrq $1,%rax",
                    "andl $1,%ecx","orq %rcx,%rax",f"cvtsi2{suffix}q %rax,%xmm0",
                    f"add{suffix} %xmm0,%xmm0",f"jmp {done}",normal+":",
                    f"cvtsi2{suffix}q %rax,%xmm0",done+":")
        else:
            fn.emit(f"cvtsi2{suffix}q %rax,%xmm0")
    if result in FLOATS:
        suffix=FLOATS[result][0]
        finite=fn.label()
        fn.emit(f"ucomi{suffix} %xmm0,%xmm0",f"jnp {finite}")
        if result=="F32":
            fn.emit("movl $0x7fc00000,%eax","movd %eax,%xmm0")
        else:
            fn.emit("movabsq $0x7ff8000000000000,%rax","movq %rax,%xmm0")
        fn.emit(finite+":",f"mov{suffix} %xmm0,{dest}(%rbp)")
    fn.emit(f"ldmxcsr {old}(%rbp)")
