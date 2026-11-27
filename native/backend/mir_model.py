"""Public MIR/1 functions, source identities, link requirements, stack bounds and seals."""
SOURCE = '''
def mxSymbols(fns,statics):
    symbols={}
    for f in values(fns):
        jPut(symbols,jGet(f,"symbol"),{"section":".text","binding":"global","source":jGet(f,"id")})
    for d in values(statics):
        jPut(symbols,jGet(d,"symbol"),{"section":".rodata","binding":"hidden-global","source":jGet(d,"id")})
    return symbols

def mxRelocations(fns,symbols):
    refs=[]
    for f in values(fns):
        for b in values(jGet(f,"blocks")):
            for inst in values(jGet(b,"instructions")):
                call=jGet(inst,"mnemonic")=="call"
                for op in values(jGet(inst,"operandTypes")):
                    t=jGet(op,"symbol")
                    if call and jGet(op,"kind")=="symbol":
                        t=jGet(op,"name")
                    if t:
                        if not jGet(symbols,t):
                            return mxFault("InvalidRelocation")
                        jPush(refs,{"node":jGet(inst,"id"),"symbol":t,"addend":bjNegative(4),"kind":"call-pcrel32" if call else "data-pcrel32"})
    return refs

def mxPath(f,known):
    m=0
    for key in values(jGet(jGet(f,"effects"),"callees")):
        size=jGet(known,bmSymbol("aura_f_",key))
        if not size:
            return 0
        n=jNum(size)
        if n>m:
            m=n
    size=mxGetNum(jGet(f,"plan"),"frameBytes")+16+m
    if size>PATHLIMIT:
        return mxFault("LayoutLimit")
    return jUint(size)

def mxPaths(fns,verify):
    reached={}
    pending=jLen(fns)
    while pending:
        count=pending
        for f in values(fns):
            name=jGet(f,"symbol")
            if not jGet(reached,name):
                path=mxPath(f,reached)
                if path:
                    jPut(reached,name,path)
                    if verify:
                        if not jEqual(path,jGet(f,"stackPathBytes")):
                            return mxFault("InvalidFrame")
                    else:
                        jPut(f,"stackPathBytes",path)
                    pending=pending-1
        if pending==count:
            return mxFault("InvalidABI")
    return 0

def bmAllocate(oir):
    out=[]
    for f in values(jGet(oir,"functions")):
        jPush(out,bpPlan(oir,f))
        if rd(FAULT):
            return 0
    return out

def bmHash(mir):
    body=jCopy(mir)
    jDel(body,"mirHash")
    return jDigest("mir",body)

def mxHeader(oir):
    m={"format":"AURA.MIR/1","backend":"aura.amd64/1","isa":"x86-64.core0-int/1","abi":"linux-sysv-amd64.aura/1"}
    for k in values(["project","revision","root","sirHash","oirHash","targetProfile","languageProfile","schemaVersions","projects","modules"]):
        jPut(m,k,jGet(oir,k))
    return m

def bmBuildPlans(oir,plans):
    mxTables()
    wr(OIR,oir)
    wr(VERIFY,0)
    wr(COUNT,0)
    wr(OPERANDS,{})
    m=mxHeader(oir)
    fns=[]
    sources=jGet(oir,"functions")
    if jLen(sources)!=jLen(plans):
        return mxFault("InvalidAllocation")
    for i in range(jLen(sources)):
        jPush(fns,mxFunction(jAt(sources,i),jAt(plans,i)))
        if rd(FAULT):
            return 0
    mxPaths(fns,0)
    st=bpStatics(oir)
    syms=mxSymbols(fns,st)
    jPut(m,"functions",fns)
    jPut(m,"codecs",rd(CODECS))
    jPut(m,"statics",st)
    jPut(m,"symbols",syms)
    jPut(m,"relocations",mxRelocations(fns,syms))
    jPut(m,"mirHash",bmHash(m))
    return m

def bmBuild(oir):
    plans=bmAllocate(oir)
    if rd(FAULT):
        return 0
    return bmBuildPlans(oir,plans)
'''
