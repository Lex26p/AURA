"""SysV AMD64 eightbyte classification and admission for fixed prototypes."""
from data_layout import INTEGERS, describe
from frontend import array, fields, name, require
from structured_semantic import demand

SYSV = "sysv-amd64/1"
PRIVATE = "aura-private/1"
BITS = {"F32Bits":4, "F64Bits":8, "V128Bits":16}
EFFECTS = {"ffi", "io", "machine", "memory"}
GPRS = ["rdi","rsi","rdx","rcx","r8","r9"]
XMMS = [f"xmm{i}" for i in range(8)]


def align(n, a):
    return (n+a-1)//a*a


def classify(types, typ):
    """Classify the bytes, respecting nested field offsets and tail padding."""
    desc=types[typ]
    if typ=="Unit":
        return []
    if desc["kind"]=="reference":
        return ["INTEGER"]
    if desc["size"]>16:
        return ["MEMORY"]
    result=["NO_CLASS"]*((desc["size"]+7)//8)

    def mark(offset, kind):
        i=offset//8
        old=result[i]
        if old=="NO_CLASS" or old==kind:
            result[i]=kind
        elif "INTEGER" in (old,kind):
            result[i]="INTEGER"
        else:
            result[i]="SSE"

    def visit(t, offset):
        node=types[t]
        if offset%node["align"]:
            return False
        if node["kind"]=="record":
            return all(visit(f,offset+d) for (_,f),d in zip(node["fields"],node["offsets"]))
        if node["kind"]=="array":
            child=node["element"]
            return all(visit(child,offset+i*types[child]["size"]) for i in range(node["length"]))
        if t=="V128Bits":
            mark(offset,"SSE")
            mark(offset+8,"SSEUP")
        else:
            mark(offset,"SSE" if t in BITS else "INTEGER")
        return True

    if not visit(typ,0):
        return ["MEMORY"]
    for i,c in enumerate(result):
        if c=="SSEUP" and (not i or result[i-1] not in ("SSE","SSEUP")):
            result[i]="SSE"
    return result


def locations(classes, gp, fp):
    regs=[]
    for i,c in enumerate(classes):
        if c=="INTEGER":
            regs.append([i*8,gp.pop(0),8])
        elif c=="SSE":
            wide=i+1<len(classes) and classes[i+1]=="SSEUP"
            regs.append([i*8,fp.pop(0),16 if wide else 8])
    return regs


def convention(types,sig):
    returns=classify(types,sig["result"])
    gp=GPRS.copy()
    fp=XMMS.copy()
    sret=returns==["MEMORY"]
    if sret:
        gp.pop(0)
    incoming=[]
    stack=0
    for t in sig["params"]:
        cls=classify(types,t)
        pointer=types[t]["kind"]=="reference"
        width=8 if pointer else types[t]["size"]
        alignment=8 if pointer else types[t]["align"]
        a={"type":t,"bytes":width,"align":alignment,"classes":cls}
        if cls==["MEMORY"] or cls.count("INTEGER")>len(gp) or cls.count("SSE")>len(fp):
            stack=align(stack,max(8,alignment))
            a["stack"]=stack
            stack+=align(width,8)
        else:
            a["registers"]=locations(cls,gp,fp)
        incoming.append(a)
    return {"args":incoming,"stackBytes":align(stack,16),"sret":sret,"classes":returns,
            "resultRegisters":[] if sret else locations(returns,["rax","rdx"],["xmm0","xmm1"])}


def effects(items):
    array(items)
    demand(all(isinstance(e,str) and e in EFFECTS for e in items) and len(set(items))==len(items),
           "ForeignEffect",items)
    return sorted(items)


def configure(p,model):
    blocks=[m["foreign"] for m in model["modules"] if "foreign" in m]
    signatures={}
    targets={}
    symbols=set()
    for t,n in BITS.items():
        demand(t not in p.decls,"DuplicateDefinition",t)
        p.types[t]=describe("abi-value",n,n,True)
    for b in blocks:
        fields(b,"signatures","bindings")
        for sig in array(b["signatures"]):
            fields(sig,"id","abi","params","result","effects","ownership","scope")
            ident=name(sig["id"])
            demand(ident not in signatures,"DuplicateSignature",ident)
            demand(sig["abi"] in (SYSV,PRIVATE),"UnsupportedForeignABI",sig["abi"])
            demand(sig["scope"]=="image" and sig["ownership"]=="borrow-call","ForeignLifetime",ident)
            require(all(isinstance(t,str) for t in array(sig["params"])) and isinstance(sig["result"],str),"foreign type")
            signatures[ident]={**sig,"effects":effects(sig["effects"])}
            p.types["Fn<"+ident+">"]=describe("fnptr",8,8,True,signature=ident)
    p.scalar_names.update(BITS)
    p.scalar_names.update("Fn<"+s+">" for s in signatures)

    def allowed(t,top=True):
        d=p.layout(t)
        if d["kind"]=="record":
            layout=d.get("representation")
            return (layout in ("C","packed") or isinstance(layout,dict)) and all(allowed(c,False) for _,c in d["fields"])
        if d["kind"]=="array":
            return not top and allowed(d["element"],False)
        if d["kind"]=="reference":
            return top and d["element"] in INTEGERS
        return t in INTEGERS or t in BITS or t=="Bool" or (top and d["kind"]=="fnptr")

    for sig in signatures.values():
        demand(all(allowed(t) for t in sig["params"]) and (sig["result"]=="Unit" or
               allowed(sig["result"]) and p.layout(sig["result"])["kind"]!="reference"),"ForeignType",sig["id"])
        if sig["abi"]==SYSV:
            for t in [sig["result"],*sig["params"]]:
                d=p.layout(t)
                demand(d["kind"]!="fnptr" or signatures[d["signature"]]["abi"]==SYSV,
                       "ForeignCallbackABI",t)
        sig["convention"]=convention(p.types,sig)
    for b in blocks:
        for entry in array(b["bindings"]):
            external="import" in entry
            fields(entry,"id","symbol","signature","import" if external else "function")
            ident=name(entry["id"])
            symbol=name(entry["symbol"])
            demand(ident not in targets and symbol not in symbols and not symbol.startswith("aura_") and
                   symbol not in ("main","start","end","edata","etext"),"ForeignSymbolConflict",symbol)
            demand(isinstance(entry["signature"],str) and entry["signature"] in signatures,"FunctionSignature",ident)
            sig=signatures[entry["signature"]]
            if external:
                demand(entry["import"] is True and sig["abi"]==SYSV and "ffi" in sig["effects"],"ForeignContract",ident)
            else:
                f=p.function(entry["function"])
                demand(not f.get("typeParams") and not f.get("witnessParams") and
                       all(len(q)==2 for q in f["params"]) and [q[1] for q in f["params"]]==sig["params"]
                       and f["result"]==sig["result"],"FunctionSignature",ident)
                seen=set()
                def body_effects(fn):
                    if fn in seen:
                        return set()
                    seen.add(fn)
                    def walk(node):
                        used=set()
                        if isinstance(node,list):
                            if node and isinstance(node[0],str):
                                op=node[0]
                                if op in ("read","write","eof"):
                                    used.add("io")
                                elif op.startswith("file."):
                                    used.update(("io","memory"))
                                elif op.startswith(("dma.","irq.","mmio.")):
                                    used.update(("machine","memory"))
                                elif op.startswith(("raw.","region.","static.")) or op in ("load.ref","store.ref","push","reserve","reserve.result","try.push"):
                                    used.add("memory")
                                elif op.startswith(("asm.","machine.","start.")) or op in ("unsafe","asm"):
                                    used.add("machine")
                                elif op=="fn.call" and len(node)>=3:
                                    used.update(effects(node[2]))
                                elif op in ("call","apply") and len(node)>1:
                                    used.update(body_effects(node[1]))
                                elif op=="wcall":
                                    used.update(EFFECTS)
                            for x in node:
                                used.update(walk(x))
                        return used
                    return walk(p.function(fn)["body"])
                demand(body_effects(f["id"])<=set(sig["effects"]),"ForeignEffect",ident)
            symbols.add(symbol)
            targets[ident]=dict(entry)
    p.foreign={"signatures":signatures,"bindings":targets}


def mutations(body,expr):
    if not isinstance(expr,list) or len(expr)<3 or expr[0]!="fn.call":
        return []
    from data_ownership import is_place, place_path
    changed=[]
    # An effectful indirect call is unstable in a place index, a loan range, or
    # between establishing an earlier argument's loan and performing the call.
    if expr[2]:
        changed.append(("<foreign>",))
    for arg in expr[3:]:
        if isinstance(arg,str) and arg.split(".")[0] in body.bindings:
            changed.extend(f.origin for f in body.region_facts(arg) if f.mutable)
        elif isinstance(arg,list) and len(arg)>2 and arg[0] in ("loan","loan.raw") and is_place(arg[2]):
            if isinstance(arg[1],str) and arg[1].startswith("Mut<"):
                changed.append(place_path(arg[2]))
    return changed


def operator(body,op,args):
    registry=body.p.foreign
    if op=="fn.addr":
        demand(len(args)==1 and isinstance(args[0],str) and args[0] in registry["bindings"],"UnknownFunctionBinding",args)
        return [op,*args],"Fn<"+registry["bindings"][args[0]]["signature"]+">"
    if op=="fn.null":
        demand(len(args)==1 and isinstance(args[0],str) and args[0] in registry["signatures"],"FunctionSignature",args)
        return [op,*args],"Fn<"+args[0]+">"
    if op in ("fn.isNull","fn.call"):
        require(bool(args),"expected function pointer")
        target,t=body.expression(args[0])
        d=body.p.layout(t)
        demand(d["kind"]=="fnptr","ExpectedFunctionPointer",t)
        if op=="fn.isNull":
            require(len(args)==1,"expected single function pointer")
            return [op,target],"Bool"
        s=registry["signatures"][d["signature"]]
        demand(len(args)==len(s["params"])+2,"ForeignArity",s["id"])
        demand(effects(args[1])==s["effects"],"ForeignEffect",s["id"])
        values=[]
        facts=[]
        for value,typ in zip(args[2:],s["params"]):
            if body.p.layout(typ)["kind"]=="reference":
                v,vt,loans=body.view_expr(value)
                demand(vt==typ,"ForeignArgumentType",typ)
                facts.extend(loans)
            else:
                demand(not body.call_effects(value),"UnstableBorrowArgument",value)
                v=body.expr(value,typ)
            values.append(v)
        body.verify_access(facts)
        return [op,target,s["id"],*values],s["result"]
    if op=="abi.bits":
        demand(len(args)>=2 and isinstance(args[0],str) and args[0] in BITS,"ForeignType",args)
        typ=args[0]
        require(len(args)==(3 if typ=="V128Bits" else 2),"machine bit pattern arity")
        return [op,typ,*(body.expr(x,"U32" if typ=="F32Bits" else "U64") for x in args[1:])],typ
    if op=="abi.word":
        require(len(args)==2 and type(args[1]) is int,"expected machine bit pattern and word index")
        val,t=body.expression(args[0])
        demand(t in BITS and 0<=args[1]<(2 if t=="V128Bits" else 1),"ForeignType",t)
        return [op,val,args[1]],"U32" if t=="F32Bits" else "U64"
    return None
