"""Core0 construction and description of typed x86 instructions."""
SOURCE = '''
def mxCat3(a,b,c):
    return jStrCat(jStrCat(a,b),c)

def mxGetNum(obj,name):
    return jNum(jGet(obj,name))

def mxAdd(set,value):
    for item in values(set):
        if jEqual(item,value):
            return set
    return jPush(set,value)

def mxKeys(obj):
    out=[]
    for key in keys(obj):
        jPush(out,key)
    return jOrder(out)

def mxHex(s):
    n=jLen(s)
    p=jAlloc(2*n)
    if not p:
        return 0
    nums=jNum("0123456789abcdef")
    chars=jNum(s)
    for i in range(n):
        v=cell(chars,i)
        h=0
        while v>=16:
            v=v-16
            h=h+1
        save(p,i*2,cell(nums,h))
        save(p,i*2+1,cell(nums,v))
    return jNode(STRING,p,n*2)

def bmSymbol(prefix,qualified):
    s=prefix
    for i in range(jLen(qualified)):
        if i:
            s=jStrCat(s,"_")
        s=jStrCat(s,mxHex(jAt(qualified,i)))
    return s

def mxReg(r,size):
    return jGet(jGet(rd(ALIASES),r),jNumStr(size))

def mxMem(size,base,delta,negative):
    address=jStrCat("[",base)
    v=jUint(delta)
    if delta:
        address=mxCat3(address,"-" if negative else "+",jNumStr(delta))
        if negative:
            v=bjNegative(delta)
    address=jStrCat(address,"]")
    if size:
        if size==1:
            prefix="BYTE PTR "
        elif size==2:
            prefix="WORD PTR "
        elif size==4:
            prefix="DWORD PTR "
        else:
            prefix="QWORD PTR "
        address=jStrCat(prefix,address)
    if not jGet(rd(OPERANDS),address):
        jPut(rd(OPERANDS),address,{"kind":"mem","base":base,"offset":v,"bits":jUint(size*8)})
    return address

def mxRip(sym):
    text=mxCat3("[rip+",sym,"]")
    jPut(rd(OPERANDS),text,{"kind":"mem","base":"rip","symbol":sym,"bits":jUint(0)})
    return text

def mxOperand(text):
    d=jGet(rd(REGDATA),text)
    if d:
        return d
    d=jGet(rd(OPERANDS),text)
    if d:
        return d
    p=jNum(text)
    n=jLen(text)
    if n and cell(p,0)>=48 and cell(p,0)<=57:
        v=0
        for i in range(n):
            byte=cell(p,i)
            if byte<48 or byte>57:
                return mxFault("InvalidMachineOperand")
            v=v*10+(byte-48)
        d={"kind":"imm","value":jUint(v)}
    else:
        d={"kind":"symbol","name":text}
    if not rd(VERIFY):
        jPut(rd(OPERANDS),text,d)
    return d

def mxOrigin(block,mid,op):
    q=jGet(rd(FN),"id")
    owner=rd(PROJECT)
    n=rd(NODE)
    orig=jGet(n,"origin")
    return {"project":jAt(q,0),"module":jAt(q,1),"definition":jAt(q,2),"revision":jGet(owner,"revision"),"root":jGet(owner,"root"),"sourceBlock":jGet(block,"sourceBlock"),"oirNode":jGet(n,"id") if n else NULL,"sourceNode":jGet(orig,"node") if n else NULL,"sourceOp":jGet(orig,"op") if n else NULL,"mirNode":mid,"machineOp":op,"role":"operation" if n else jGet(block,"role")}

def mxImplicit(meta,mn):
    read=jGet(meta,"reads")
    write=jGet(meta,"writes")
    mem=jGet(meta,"memory")
    if mn=="push" or mn=="pop" or mn=="call" or mn=="ret":
        mxAdd(read,"rsp")
        mxAdd(write,"rsp")
        jPush(mem,{"access":"write" if mn=="push" or mn=="call" else "read","implicit":"stack","bits":jUint(64)})
    if mn=="call":
        for r in values(["rdi","rsi","rdx","rcx","r8","r9"]):
            mxAdd(read,r)
        for r in values(rd(CALLERS)):
            mxAdd(write,r)
        jPut(meta,"flagsClobbered",rd(FLAGS))
    elif mn=="ret":
        mxAdd(read,"rax")
    elif mn=="syscall":
        for r in values(["rax","rdi","rsi","rdx"]):
            mxAdd(read,r)
        for r in values(["rax","rcx","r11"]):
            mxAdd(write,r)
        jPush(mem,{"access":"external","implicit":"linux-syscall"})
    elif mn=="rep movsb":
        for r in values(["rcx","rsi","rdi"]):
            mxAdd(read,r)
            mxAdd(write,r)
        jPut(meta,"flagsRead",["DF"])
        jPush(mem,{"access":"read","implicit":"rsi","bits":jUint(8)})
        jPush(mem,{"access":"write","implicit":"rdi","bits":jUint(8)})
    jOrder(read)
    jOrder(write)
    return 0

def mxOperandEffect(meta,d,i,get,put,mn):
    ix=jUint(i)
    kind=jGet(d,"kind")
    bits=jGet(d,"bits")
    if not bits:
        bits=jUint(0)
    jPush(jGet(meta,"operandTypes"),d)
    jPush(jGet(meta,"widths"),bits)
    if get:
        jPush(jGet(meta,"sources"),ix)
    if put:
        jPush(jGet(meta,"results"),ix)
    if kind=="reg":
        name=jGet(d,"name")
        if get:
            mxAdd(jGet(meta,"reads"),name)
        if put:
            mxAdd(jGet(meta,"writes"),name)
    elif kind=="mem":
        mxAdd(jGet(meta,"reads"),jGet(d,"base"))
        if mn!="lea":
            if get:
                jPush(jGet(meta,"memory"),{"access":"read","operand":ix,"bits":bits})
            if put:
                jPush(jGet(meta,"memory"),{"access":"write","operand":ix,"bits":bits})
    return 0

def mxMeta(mn,args):
    op=jGet(rd(OPCODES),mn)
    if not op:
        return mxFault("InvalidInstruction")
    m={"opID":op,"version":jUint(1),"operandTypes":[],"widths":[],"sources":[],"results":[],"reads":[],"writes":[],"memory":[],"flagsRead":[],"flagsClobbered":[],"condition":"always"}
    branch=jPrefix(mn,"j")
    if (branch and mn!="jmp") or jPrefix(mn,"set"):
        start=1 if branch else 3
        cond=bSlice(mn,start,jLen(mn)-start)
        jPut(m,"flagsRead",jGet(rd(CC),cond))
        jPut(m,"condition",cond)
    arithmetic=mn=="add" or mn=="sub" or mn=="xor" or mn=="imul" or mn=="shl" or mn=="shr"
    if arithmetic or mn=="cmp" or mn=="test":
        jPut(m,"flagsClobbered",rd(FLAGS))
    dest=not branch and mn!="cmp" and mn!="test" and mn!="push" and mn!="call"
    for i in range(jLen(args)):
        mxOperandEffect(m,mxOperand(jAt(args,i)),i,i or not dest or (arithmetic and jLen(args)!=3),not i and dest,mn)
    mxImplicit(m,mn)
    return m

def mxEmit(mn,args):
    if rd(FAULT):
        return 0
    b=rd(CUR)
    inst=jGet(b,"instructions")
    count=rd(COUNT)
    if count>=rd(BUDGET):
        return mxFault("ResourceLimit")
    wr(COUNT,count+1)
    index=jLen(inst)
    if rd(VERIFY):
        index=mxGetNum(b,"checked")
    mid=mxCat3(jGet(b,"id"),".",jNumStr(index))
    savedNext=rd(NEXT)
    savedPool=rd(POOL)
    m=mxMeta(mn,args)
    jPut(m,"id",mid)
    jPut(m,"mnemonic",mn)
    jPut(m,"operands",args)
    jPut(m,"origin",mxOrigin(b,mid,jGet(m,"opID")))
    jPut(m,"dependencyRef",jGet(rd(NODE),"id") if rd(NODE) else NULL)
    if rd(VERIFY):
        row=jAt(jGet(jGet(b,"submitted"),"instructions"),index)
        if not jEqual(m,row):
            if not jEqual(jGet(m,"origin"),jGet(row,"origin")):
                return mxFault("InvalidOrigin")
            return mxFault("InvalidInstruction")
        wr(NEXT,savedNext)
        wr(POOL,savedPool)
        return jPut(b,"checked",jUint(index+1))
    return jPush(inst,m)

def mxBlock(role,src,edge):
    blocks=rd(BLOCKS)
    label=mxCat3(rd(PREFIX),"_",jNumStr(jLen(blocks)))
    b={"id":label,"label":label,"sourceBlock":src,"edge":edge,"role":role,"anchors":[],"instructions":[],"predecessors":[],"successors":[],"terminator":NULL}
    if rd(VERIFY):
        submitted=jAt(jGet(rd(VERIFY),"blocks"),jLen(blocks))
        jPut(b,"submitted",submitted if submitted else NULL)
        jPut(b,"checked",jUint(0))
    jPush(blocks,b)
    return b

def mxJump(dest):
    block=rd(CUR)
    mxEmit("jmp",[jGet(dest,"label")])
    jPut(block,"successors",[jGet(dest,"id")])
    jPut(block,"terminator","jmp")
    mxAdd(jGet(dest,"predecessors"),jGet(block,"id"))
    return 0

def mxBranch(cond,yes,no):
    block=rd(CUR)
    mxEmit(jStrCat("j",cond),[jGet(yes,"label")])
    mxEmit("jmp",[jGet(no,"label")])
    jPut(block,"successors",[jGet(yes,"id"),jGet(no,"id")])
    jPut(block,"terminator","jmp")
    mxAdd(jGet(yes,"predecessors"),jGet(block,"id"))
    mxAdd(jGet(no,"predecessors"),jGet(block,"id"))
    return 0
'''
