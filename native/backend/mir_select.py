"""Core0 instruction selection for Core0 operations and explicit error continuations."""
SOURCE = '''
def mxEncode(t):
    if jGet(t,"result")!="U8.Overflow":
        return mxEmit("shl",["rax","32"])
    return 0

def mxNumeric(n,op):
    mxRead(mxArg(n,0),"rax")
    if jLen(jGet(n,"operands"))==2:
        mxRead(mxArg(n,1),"r10")
    out=jGet(n,"result")
    if op=="u8.widen":
        return mxWrite(out,"rax")
    width8=jPrefix(op,"u8.")
    start=3 if width8 else 4
    action=bSlice(op,start,jLen(op)-start)
    cc=jGet({"eq":"e","ne":"ne","lt":"b","le":"be","gt":"a","ge":"ae"},action)
    if cc:
        mxEmit("cmp",["eax","r10d"])
        mxEmit(jStrCat("set",cc),["al"])
        mxEmit("movzx",["eax","al"])
        return mxWrite(out,"rax")
    failure="a"
    if op=="u32.convert.exact":
        mxEmit("cmp",["eax","255"])
    elif jPrefix(action,"mul"):
        mxEmit("imul",["rax","r10"])
        if width8:
            mxEmit("cmp",["rax","255"])
        else:
            mxEmit("mov",["r11d","4294967295"])
            mxEmit("cmp",["rax","r11"])
    elif jPrefix(action,"add") or jPrefix(action,"sub"):
        add=jPrefix(action,"add")
        mxEmit("add" if add else "sub",["eax","r10d"])
        if add and width8:
            mxEmit("cmp",["eax","255"])
        else:
            failure="b"
    else:
        return mxFault("UnknownRequiredOp")
    ok=mxBlock("checked-ok",rd(SRC),NULL)
    err=mxBlock("checked-error",rd(SRC),NULL)
    join=mxBlock("continuation",rd(SRC),NULL)
    mxBranch(failure,err,ok)
    wr(CUR,ok)
    t=jGet(n,"type")
    mxEncode(t)
    mxWrite(out,"rax")
    mxJump(join)
    wr(CUR,err)
    mxEmit("mov",["eax",mxError(t,jAt(jGet(n,"errors"),0))])
    mxWrite(out,"rax")
    mxJump(join)
    wr(CUR,join)
    return 0

def mxPort(n,op):
    lab=op=="port.emit034"
    arg=mxArg(n,0)
    if lab:
        mxRead(arg,"rax")
        slot=jGet(rd(PLAN),"ioTemp")
        mxEmit("mov",[mxMem(2,"rbp",mxSlot(slot),1),"ax"])
        mxSlotAddr(slot,"rsi")
        size=2
    else:
        mxPlace(arg,"rsi")
        size=mxGetNum(mxTo(mxType(arg)),"array")
    mxEmit("mov",["edi","1"])
    mxEmit("mov",["edx",jNumStr(size)])
    mxEmit("mov",["eax","1"])
    mxEmit("syscall",[])
    ok=mxBlock("port-complete",rd(SRC),NULL)
    fail=mxBlock("port-incomplete",rd(SRC),NULL)
    join=mxBlock("continuation",rd(SRC),NULL)
    mxEmit("mov",["r10d",jNumStr(size)])
    mxEmit("cmp",["rax","r10"])
    mxBranch("e",ok,fail)
    wr(CUR,ok)
    if not lab:
        mxEncode(jGet(n,"type"))
        mxWrite(jGet(n,"result"),"rax")
    mxJump(join)
    wr(CUR,fail)
    if lab:
        mxEmit("mov",["edi","74"])
        mxEmit("mov",["eax","60"])
        mxEmit("syscall",[])
        jPut(fail,"terminator","syscall")
    else:
        err=mxBlock("port-error",rd(SRC),NULL)
        short=mxBlock("port-short",rd(SRC),NULL)
        mxEmit("test",["rax","rax"])
        mxBranch("s",err,short)
        wr(CUR,err)
        mxEmit("mov",["eax",mxError(jGet(n,"type"),"WriteFailure")])
        mxWrite(jGet(n,"result"),"rax")
        mxJump(join)
        wr(CUR,short)
        mxEmit("mov",["eax",mxError(jGet(n,"type"),"ShortWrite")])
        mxWrite(jGet(n,"result"),"rax")
        mxJump(join)
    wr(CUR,join)
    return 0

def mxStatic(a):
    for d in values(jGet(rd(OIR),"types")):
        k=jGet(d,"key")
        if jGet(d,"kind")=="static" and jEqual(jAt(k,1),jGet(a,"module")) and jEqual(jAt(k,2),jGet(a,"def")):
            return bmSymbol("aura_d_",k)
    return mxFault("MissingTarget")

def mxConstruct(n,op):
    t=jGet(n,"type")
    args=jGet(n,"args")
    out=jGet(n,"result")
    if op=="record.field":
        vid=mxArg(n,0)
        mxPlace(vid,"rax")
        off=bpFieldOffset(rd(OIR),mxTo(mxType(vid)),jAt(args,1))
        if off:
            mxEmit("mov",["r11d",jNumStr(off)])
            mxEmit("add",["rax","r11"])
        return mxWrite(out,"rax")
    if op=="enum.make":
        variants=jGet(bpDecl(rd(OIR),t),"variants")
        for i in range(jLen(variants)):
            if jEqual(jAt(variants,i),jAt(args,1)):
                mxEmit("mov",["eax",jNumStr(i)])
                return mxWrite(out,"rax")
        return mxFault("BadVariant")
    mxOwn(out,"r10")
    for i in range(jLen(jGet(n,"operands"))):
        if op=="record.make":
            off=bpFieldOffset(rd(OIR),t,jGet(jAt(jAt(args,1),i),"field"))
        else:
            off=mxSize(jGet(t,"element"))*i
        mxStore(mxArg(n,i),"r10",off)
    return 0

def mxOperation(n):
    op=jGet(n,"opcode")
    out=jGet(n,"result")
    a=mxArg(n,0)
    if jPrefix(op,"u8.") or jPrefix(op,"u32."):
        return mxNumeric(n,op)
    if op=="copy" or op=="move":
        return mxCopyVal(a,out)
    if op=="stack.place":
        mxSlotAddr(jGet(jGet(rd(PLAN),"objects"),out),"rax")
        return mxWrite(out,"rax")
    if op=="static.place":
        sym=mxStatic(jAt(jGet(n,"args"),0))
        mxEmit("lea",["rax",mxRip(sym)])
        return mxWrite(out,"rax")
    if op=="borrow.read" or op=="borrow.write":
        mxPlace(a,"rax")
        return mxWrite(out,"rax")
    if op=="borrow.end":
        return 0
    if op=="ref.load" or op=="ref.store":
        mxPlace(a,"r10")
        if op=="ref.load":
            return mxLoad(out,"r10")
        return mxStore(mxArg(n,1),"r10",0)
    if op=="record.make" or op=="record.field" or op=="array.make" or op=="enum.make":
        return mxConstruct(n,op)
    if op=="result.ok":
        mxRead(a,"rax")
        mxEncode(jGet(n,"type"))
        return mxWrite(out,"rax")
    if op=="result.err":
        mxEmit("mov",["eax",mxError(jGet(n,"type"),jAt(jGet(n,"args"),1))])
        return mxWrite(out,"rax")
    if op=="call":
        return mxCall(n)
    if op=="port.write" or op=="port.emit034":
        return mxPort(n,op)
    return mxFault("UnknownRequiredOp")
'''
