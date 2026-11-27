"""Native block subdivision, checked transfers, parallel edge moves and source anchors."""
SOURCE = '''
def mxEdgeTarget(edge):
    return jGet(rd(DESTS),jGet(edge,"id"))

def mxArrayTerm(n,arms):
    ok=jGet(arms,"Ok")
    a=mxArg(n,0)
    t=mxTo(mxType(a))
    mxRead(mxArg(n,1),"r10")
    mxEmit("cmp",["r10d",jNumStr(mxGetNum(t,"array"))])
    passblock=mxBlock("in-bounds",rd(SRC),NULL)
    mxBranch("b",passblock,mxEdgeTarget(jGet(arms,"Bounds")))
    wr(CUR,passblock)
    mxPlace(a,"r11")
    mxEmit("mov",["eax",jNumStr(mxSize(jGet(t,"element")))])
    mxEmit("imul",["r10","rax"])
    mxEmit("add",["r10","r11"])
    if jGet(n,"opcode")=="array.read":
        mxLoad(jAt(jGet(ok,"arguments"),0),"r10")
    else:
        mxStore(mxArg(n,2),"r10",0)
    return mxJump(mxEdgeTarget(ok))

def mxCases(names,targets,codes):
    if not jLen(names):
        return mxFault("InvalidTransition")
    last=jLen(names)-1
    for i in range(last):
        tag=jAt(names,i)
        after=mxBlock("next-case",rd(SRC),NULL)
        code=jNum(jGet(codes,tag)) if codes else i
        mxEmit("cmp",["eax",jNumStr(code)])
        mxBranch("e",jGet(targets,tag),after)
        wr(CUR,after)
    return mxJump(jGet(targets,jAt(names,last)))

def mxResultTerm(n,arms):
    a=mxArg(n,0)
    ok=jGet(arms,"Ok")
    t=mxType(a)
    form=jGet(rd(CODECS),jGet(t,"result"))
    mxRead(a,"rax")
    passblock=mxBlock("result-ok",rd(SRC),NULL)
    err=mxBlock("result-error",rd(SRC),NULL)
    if jGet(t,"result")=="U8.Overflow":
        mxEmit("cmp",["eax","256"])
        mxBranch("b",passblock,err)
    else:
        mxEmit("test",["eax","eax"])
        mxBranch("e",passblock,err)
    wr(CUR,passblock)
    if jGet(t,"result")!="U8.Overflow":
        mxEmit("shr",["rax","32"])
    mxWrite(jAt(jGet(ok,"arguments"),0),"rax")
    mxJump(mxEdgeTarget(ok))
    wr(CUR,err)
    propagate=jGet(n,"opcode")=="result.propagate"
    targets={}
    names=jGet(form,"errors")
    for name in values(names):
        if propagate:
            b=mxBlock("propagate-error",rd(SRC),NULL)
        else:
            b=mxEdgeTarget(jGet(arms,name))
        jPut(targets,name,b)
    mxCases(names,targets,jGet(form,"err"))
    if propagate:
        mapping={}
        for row in values(jAt(jGet(n,"args"),2)):
            jPut(mapping,jGet(row,"from"),jGet(row,"to"))
        for name in values(names):
            wr(CUR,jGet(targets,name))
            mxReturn(0,jGet(mapping,name))
    return 0

def mxTerm(n,block):
    arms={}
    for eid in values(jGet(block,"outgoing")):
        e=jGet(rd(EDGES),eid)
        jPut(arms,jGet(e,"arm"),e)
    op=jGet(n,"opcode")
    a=mxArg(n,0)
    if op=="br":
        return mxJump(mxEdgeTarget(jGet(arms,"jump")))
    if op=="condbr":
        mxRead(a,"rax")
        mxEmit("test",["eax","eax"])
        return mxBranch("ne",mxEdgeTarget(jGet(arms,"true")),mxEdgeTarget(jGet(arms,"false")))
    if op=="enum.match":
        mxRead(a,"rax")
        targets={}
        for name in keys(arms):
            jPut(targets,name,mxEdgeTarget(jGet(arms,name)))
        return mxCases(jGet(bpDecl(rd(OIR),mxType(a)),"variants"),targets,0)
    if op=="matchResult" or op=="result.propagate":
        return mxResultTerm(n,arms)
    if op=="array.read" or op=="array.write":
        return mxArrayTerm(n,arms)
    if op=="return" or op=="return.unit":
        return mxReturn(a,0)
    return mxFault("UnknownRequiredOp")

def mxMoves(edge):
    dest=jGet(rd(ORIGINAL),jGet(edge,"to"))
    temps=jGet(jGet(rd(PLAN),"edgeTemps"),jGet(edge,"id"))
    count=jLen(temps)
    for i in range(count):
        slot=jAt(temps,i)
        if slot!=NULL:
            mxSlotAddr(slot,"r10")
            mxStore(jAt(jGet(edge,"arguments"),i),"r10",0)
    for i in range(count):
        slot=jAt(temps,i)
        if slot!=NULL:
            mxSlotAddr(slot,"r10")
            mxLoad(jAt(jGet(dest,"parameters"),i),"r10")
    return mxJump(jGet(rd(SOURCES),jGet(dest,"id")))

def mxStart(n):
    wr(NODE,n)
    b=rd(CUR)
    key=jGet(n,"id")
    deps={}
    for k in values(["opcode","dependencies","accesses","effects","errors","halts","origin"]):
        jPut(deps,k,jGet(n,k))
    jPut(rd(DEPS),key,deps)
    offset=jGet(b,"checked") if rd(VERIFY) else jUint(jLen(jGet(b,"instructions")))
    row={"oirNode":key,"at":offset}
    return jPush(jGet(b,"anchors"),row)

def mxSetup(fn,plan):
    wr(FN,fn)
    wr(PLAN,plan)
    wr(BLOCKS,[])
    wr(DEPS,{})
    wr(SOURCES,{})
    wr(ORIGINAL,{})
    wr(DESTS,{})
    wr(EDGES,{})
    wr(TYPES,{})
    wr(NODE,0)
    q=jGet(fn,"id")
    wr(PREFIX,jStrCat(".L",bmSymbol("aura_f_",q)))
    for p in values(jGet(rd(OIR),"projects")):
        if jEqual(jGet(jGet(p,"input"),"id"),jAt(q,0)):
            wr(PROJECT,p)
            break
    for v in values(jGet(fn,"values")):
        jPut(rd(TYPES),jGet(v,"id"),jGet(v,"type"))
    entry=mxBlock("prologue",NULL,NULL)
    for b in values(jGet(fn,"blocks")):
        id=jGet(b,"id")
        jPut(rd(ORIGINAL),id,b)
        jPut(rd(SOURCES),id,mxBlock("source",id,NULL))
    for e in values(jGet(fn,"edges")):
        id=jGet(e,"id")
        jPut(rd(EDGES),id,e)
        jPut(rd(DESTS),id,mxBlock("edge",jGet(e,"from"),id))
    wr(EXIT,mxBlock("epilogue",NULL,NULL))
    wr(CUR,entry)
    mxPrologue()
    wr(CUR,rd(EXIT))
    return mxEpilogue()

def mxFunction(fn,plan):
    mxSetup(fn,plan)
    for b in values(jGet(fn,"blocks")):
        source=jGet(b,"id")
        wr(SRC,source)
        wr(CUR,jGet(rd(SOURCES),source))
        for n in values(jGet(b,"operations")):
            mxStart(n)
            mxOperation(n)
            if rd(FAULT):
                return 0
        term=jGet(b,"terminator")
        mxStart(term)
        mxTerm(term,b)
        for id in values(jGet(b,"outgoing")):
            wr(CUR,jGet(rd(DESTS),id))
            mxMoves(jGet(rd(EDGES),id))
    for b in values(rd(BLOCKS)):
        jOrder(jGet(b,"predecessors"))
    return {"id":jGet(fn,"id"),"symbol":bmSymbol("aura_f_",jGet(fn,"id")),"signature":jGet(fn,"signature"),"plan":plan,"effects":jGet(fn,"effects"),"blocks":rd(BLOCKS),"dependencyMap":rd(DEPS)}
'''
