"""Detached MIR/1 verification against the immutable OIR, ISA controls and physical plan."""
SOURCE = '''
def mvLegal(n):
    mn=jGet(n,"mnemonic")
    if not jEqual(jGet(rd(OPCODES),mn),jGet(n,"opID")):
        return mxFault("InvalidInstruction")
    ops=jGet(n,"operandTypes")
    count=jLen(ops)
    a=jAt(ops,0)
    b=jAt(ops,1)
    x=jGet(a,"kind")
    y=jGet(b,"kind")
    w=mxGetNum(a,"bits")
    v=mxGetNum(b,"bits")
    ar=jGet(n,"operands")
    if jLen(ar)!=count:
        return mxFault("InvalidMachineOperand")
    if jPrefix(mn,"j") or mn=="call":
        ok=count==1 and x=="symbol"
    elif mn=="ret" or mn=="syscall" or mn=="rep movsb":
        ok=not count
    elif mn=="push" or mn=="pop":
        ok=count==1 and x=="reg" and w==64
    elif jPrefix(mn,"set"):
        ok=count==1 and (x=="reg" or x=="mem") and w==8
    elif mn=="lea":
        ok=count==2 and x=="reg" and w==64 and y=="mem"
    elif mn=="movzx":
        ok=count==2 and x=="reg" and (y=="reg" or y=="mem") and (v==8 or v==16) and w>v
    elif mn=="shl" or mn=="shr":
        ok=count==2 and (x=="reg" or x=="mem") and (y=="imm" or jEqual(jAt(ar,1),"cl"))
    elif mn=="imul":
        ok=(count==2 or count==3) and x=="reg" and (w==16 or w==32 or w==64) and (not v or w==v)
    else:
        ok=count==2 and (x=="reg" or x=="mem") and (y=="imm" or ((x!="mem" or y!="mem") and v==w))
    if not ok:
        return mxFault("InvalidMachineOperand")
    return 0

def mvPhysical(block,index):
    preds={}
    for b in values(block):
        id=jGet(b,"id")
        if jGet(preds,id) or not jEqual(id,jGet(b,"label")):
            return mxFault("InvalidTransition")
        jPut(preds,id,[])
    for b in values(block):
        rows=jGet(b,"instructions")
        if not jLen(rows):
            return mxFault("InvalidTransition")
        last=jLen(rows)-1
        term=jGet(jAt(rows,last),"mnemonic")
        if not jEqual(term,jGet(b,"terminator")) or (term!="jmp" and term!="ret" and term!="syscall"):
            return mxFault("InvalidTransition")
        direct=[]
        for i in range(jLen(rows)):
            ins=jAt(rows,i)
            id=jGet(ins,"id")
            if jGet(index,id):
                return mxFault("InvalidInstruction")
            jPut(index,id,1)
            mvLegal(ins)
            if rd(FAULT):
                return 0
            mn=jGet(ins,"mnemonic")
            if jPrefix(mn,"j"):
                if (mn=="jmp" and i!=last) or (mn!="jmp" and (i+1!=last or term!="jmp")):
                    return mxFault("InvalidTransition")
                lab=jAt(jGet(ins,"operands"),0)
                p=jGet(preds,lab)
                if not p:
                    return mxFault("InvalidTransition")
                mxAdd(p,jGet(b,"id"))
                jPush(direct,lab)
            elif mn=="ret" and i!=last:
                return mxFault("InvalidTransition")
        if not jEqual(direct,jGet(b,"successors")):
            return mxFault("InvalidTransition")
    for b in values(block):
        p=jGet(preds,jGet(b,"id"))
        if not jEqual(jOrder(p),jGet(b,"predecessors")):
            return mxFault("InvalidTransition")
    return 0

def mvFunction(oir,fn,f):
    if jLen(f)!=8 or not jEqual(jGet(f,"id"),jGet(fn,"id")) or not jEqual(jGet(f,"signature"),jGet(fn,"signature")):
        return mxFault("InvalidMIR")
    plan=jGet(f,"plan")
    if not bpValidatePlan(oir,fn,plan):
        return mxFault("InvalidAllocation")
    if not jEqual(jGet(f,"effects"),jGet(fn,"effects")):
        return mxFault("InvalidDependency")
    if not jEqual(jGet(f,"symbol"),bmSymbol("aura_f_",jGet(fn,"id"))):
        return mxFault("InvalidSymbol")
    mvPhysical(jGet(f,"blocks"),{})
    if rd(FAULT):
        return 0
    wr(VERIFY,f)
    shadow=mxFunction(fn,plan)
    wr(VERIFY,0)
    if rd(FAULT):
        return 0
    if not jEqual(jGet(f,"dependencyMap"),jGet(shadow,"dependencyMap")):
        return mxFault("InvalidDependency")
    blocks=jGet(shadow,"blocks")
    if jLen(blocks)!=jLen(jGet(f,"blocks")):
        return mxFault("InvalidTransition")
    for b in values(blocks):
        given=jGet(b,"submitted")
        if jLen(given)!=10 or mxGetNum(b,"checked")!=jLen(jGet(given,"instructions")):
            return mxFault("InvalidInstruction")
        for k in values(["id","label","sourceBlock","role","edge","anchors","successors","predecessors","terminator"]):
            if not jEqual(jGet(given,k),jGet(b,k)):
                return mxFault("InvalidOrigin" if k=="anchors" else "InvalidTransition")
    return 0

def bmValidate(oir,mir):
    mxTables()
    wr(OIR,oir)
    wr(VERIFY,0)
    wr(COUNT,0)
    wr(OPERANDS,{})
    header=mxHeader(oir)
    if jLen(mir)!=jLen(header)+6:
        return mxFault("InvalidMIR")
    for k in keys(header):
        if not jEqual(jGet(header,k),jGet(mir,k)):
            return mxFault("SnapshotMismatch" if k=="oirHash" or k=="root" or k=="revision" else "InvalidMIR")
    if not jEqual(jGet(mir,"codecs"),rd(CODECS)):
        return mxFault("InvalidMIR")
    statics=jGet(mir,"statics")
    if not jEqual(bpStatics(oir),statics):
        return mxFault("InvalidStatic")
    fn=jGet(oir,"functions")
    fns=jGet(mir,"functions")
    if jLen(fn)!=jLen(fns):
        return mxFault("InvalidMIR")
    for i in range(jLen(fn)):
        mvFunction(oir,jAt(fn,i),jAt(fns,i))
        if rd(FAULT):
            return 0
    mxPaths(fns,1)
    syms=mxSymbols(fns,statics)
    if not jEqual(syms,jGet(mir,"symbols")):
        return mxFault("InvalidSymbol")
    if not jEqual(mxRelocations(fns,syms),jGet(mir,"relocations")):
        return mxFault("InvalidRelocation")
    return 0
'''
