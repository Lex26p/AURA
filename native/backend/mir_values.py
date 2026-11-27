"""Core0 lowering of physical locations and the System V function boundary."""
SOURCE = '''
def mxType(vid):
    return jGet(rd(TYPES),vid)

def mxLoc(vid):
    return jGet(jGet(rd(PLAN),"values"),vid)

def mxSlot(slot):
    return mxGetNum(jGet(jGet(rd(PLAN),"slots"),slot),"offset")

def mxAgg(t):
    if jGet(t,"array"):
        return 1
    if jGet(t,"nominal"):
        return jGet(bpDecl(rd(OIR),t),"kind")=="record"
    return 0

def mxSize(t):
    return bpSize(rd(OIR),t)

def mxTo(t):
    place=jGet(t,"place")
    if place:
        return place
    to=jGet(t,"to")
    return to if to else t

def mxReadMem(size,base,target,offset,negative):
    if size==1 or size==2:
        return mxEmit("movzx",[mxReg(target,4),mxMem(size,base,offset,negative)])
    if size==4 or size==8:
        return mxEmit("mov",[mxReg(target,size),mxMem(size,base,offset,negative)])
    if size:
        return mxFault("InvalidMachineOperand")
    return 0

def mxRead(vid,target):
    t=mxType(vid)
    if t=="Unit":
        alias=mxReg(target,4)
        return mxEmit("xor",[alias,alias])
    loc=mxLoc(vid)
    size=mxSize(t)
    kind=jGet(loc,"kind")
    if kind=="literal":
        val=jNum(jAt(jGet(loc,"value"),0))
        return mxEmit("mov",[mxReg(target,4),jNumStr(val)])
    if kind=="reg":
        w=8 if size==8 else 4
        return mxEmit("mov",[mxReg(target,w),mxReg(jGet(loc,"reg"),w)])
    if kind=="stack":
        return mxReadMem(size,"rbp",target,mxSlot(jGet(loc,"slot")),1)
    return mxFault("InvalidAllocation")

def mxWrite(vid,src):
    t=mxType(vid)
    if t=="Unit":
        return 0
    loc=mxLoc(vid)
    size=mxSize(t)
    kind=jGet(loc,"kind")
    if kind=="reg":
        w=8 if size==8 else 4
        return mxEmit("mov",[mxReg(jGet(loc,"reg"),w),mxReg(src,w)])
    if kind=="stack":
        return mxEmit("mov",[mxMem(size,"rbp",mxSlot(jGet(loc,"slot")),1),mxReg(src,size)])
    return mxFault("InvalidAllocation")

def mxSlotAddr(slot,r):
    return mxEmit("lea",[r,mxMem(0,"rbp",mxSlot(slot),1)])

def mxOwn(vid,r):
    l=mxLoc(vid)
    if jGet(l,"kind")!="stack":
        return mxFault("InvalidAllocation")
    return mxSlotAddr(jGet(l,"slot"),r)

def mxPlace(vid,r):
    t=mxType(vid)
    if jGet(t,"ref") or jGet(t,"place"):
        return mxRead(vid,r)
    return mxOwn(vid,r)

def mxCopyBytes(n):
    if n:
        mxEmit("mov",["ecx",jNumStr(n)])
        mxEmit("rep movsb",[])
    return 0

def mxCopyVal(vid,dest):
    t=mxType(dest)
    if t=="Unit":
        return 0
    if mxAgg(t):
        mxPlace(vid,"rsi")
        mxOwn(dest,"rdi")
        return mxCopyBytes(mxSize(t))
    if jGet(mxType(vid),"place"):
        mxRead(vid,"r10")
        mxReadMem(mxSize(t),"r10","rax",0,0)
    else:
        mxRead(vid,"rax")
    return mxWrite(dest,"rax")

def mxStore(vid,dst,offset):
    t=mxType(vid)
    if t=="Unit":
        return 0
    if mxAgg(t):
        mxOwn(vid,"rsi")
        mxEmit("lea",["rdi",mxMem(0,dst,offset,0)])
        return mxCopyBytes(mxSize(t))
    mxRead(vid,"rax")
    size=mxSize(t)
    return mxEmit("mov",[mxMem(size,dst,offset,0),mxReg("rax",size)])

def mxLoad(dest,base):
    t=mxType(dest)
    if t=="Unit":
        return 0
    if mxAgg(t):
        mxEmit("mov",["rsi",base])
        mxOwn(dest,"rdi")
        return mxCopyBytes(mxSize(t))
    mxReadMem(mxSize(t),base,"rax",0,0)
    return mxWrite(dest,"rax")

def mxParameter(arg):
    kind=jGet(arg,"kind")
    if kind=="unit":
        return 0
    vid=jStrCat("p:",jGet(arg,"id"))
    t=mxType(vid)
    indirect=bpIndirect(rd(OIR),t)
    size=8 if indirect else mxSize(t)
    if kind=="stack":
        mxReadMem(size,"rbp","rax",mxGetNum(arg,"offset"),0)
    elif size==1 or size==2:
        mxEmit("movzx",["eax",mxReg(jGet(arg,"reg"),size)])
    else:
        mxEmit("mov",[mxReg("rax",size),mxReg(jGet(arg,"reg"),size)])
    if indirect:
        slot=jGet(jGet(rd(PLAN),"incomingPointers"),jGet(arg,"id"))
        return mxEmit("mov",[mxMem(8,"rbp",mxSlot(slot),1),"rax"])
    return mxWrite(vid,"rax")

def mxPrologue():
    p=rd(PLAN)
    mxEmit("push",["rbp"])
    mxEmit("mov",["rbp","rsp"])
    frame=mxGetNum(p,"frameBytes")
    if frame:
        mxEmit("sub",["rsp",jNumStr(frame)])
    saved=jGet(p,"saved")
    for name in values(mxKeys(saved)):
        mxEmit("mov",[mxMem(8,"rbp",mxSlot(jGet(saved,name)),1),name])
    hidden=jGet(p,"hiddenResult")
    if hidden!=NULL:
        mxEmit("mov",[mxMem(8,"rbp",mxSlot(hidden),1),"rdi"])
    for arg in values(jGet(jGet(p,"abi"),"arguments")):
        mxParameter(arg)
    incoming=jGet(p,"incomingPointers")
    for name in values(mxKeys(incoming)):
        vid=jStrCat("p:",name)
        mxReadMem(8,"rbp","rsi",mxSlot(jGet(incoming,name)),1)
        mxOwn(vid,"rdi")
        mxCopyBytes(mxSize(mxType(vid)))
    return mxJump(jGet(rd(SOURCES),jGet(rd(FN),"entry")))

def mxEpilogue():
    saved=jGet(rd(PLAN),"saved")
    for name in values(mxKeys(saved)):
        mxReadMem(8,"rbp",name,mxSlot(jGet(saved,name)),1)
    mxEmit("mov",["rsp","rbp"])
    mxEmit("pop",["rbp"])
    mxEmit("ret",[])
    return jPut(rd(CUR),"terminator","ret")

def mxError(t,name):
    c=jGet(rd(CODECS),jGet(t,"result"))
    return jNumStr(jNum(jGet(jGet(c,"err"),name)))

def mxReturn(vid,error):
    t=jGet(jGet(rd(FN),"signature"),"result")
    if t!="Unit":
        hidden=jGet(rd(PLAN),"hiddenResult")
        if not error and mxAgg(t):
            mxOwn(vid,"rsi")
            mxReadMem(8,"rbp","rdi",mxSlot(hidden),1)
            mxCopyBytes(mxSize(t))
            mxReadMem(8,"rbp","rax",mxSlot(hidden),1)
        else:
            if error:
                mxEmit("mov",["eax",mxError(t,error)])
            else:
                mxRead(vid,"rax")
            if bpIndirect(rd(OIR),t):
                mxReadMem(8,"rbp","r10",mxSlot(hidden),1)
                size=mxSize(t)
                mxEmit("mov",[mxMem(size,"r10",0,0),mxReg("rax",size)])
                mxEmit("mov",["rax","r10"])
    return mxJump(rd(EXIT))

def mxArg(node,i):
    return jGet(jAt(jGet(node,"operands"),i),"value")

def mxCall(node):
    key=jGet(node,"callee")
    target=bpFind(rd(OIR),key)
    conv=bpAbi(rd(OIR),jGet(target,"signature"))
    args=jGet(conv,"arguments")
    for i in range(jLen(args)):
        arg=jAt(args,i)
        kind=jGet(arg,"kind")
        if kind=="unit":
            continue
        vid=mxArg(node,i)
        dest="rax" if kind=="stack" else jGet(arg,"reg")
        if bpIndirect(rd(OIR),mxType(vid)):
            mxOwn(vid,dest)
        else:
            mxRead(vid,dest)
        if kind=="stack":
            mxEmit("mov",[mxMem(8,"rsp",mxGetNum(arg,"offset")-16,0),"rax"])
    ch=jGet(conv,"result")
    if ch=="hidden":
        mxOwn(jGet(node,"result"),"rdi")
    mxEmit("call",[bmSymbol("aura_f_",key)])
    if ch=="direct":
        mxWrite(jGet(node,"result"),"rax")
    return 0
'''
