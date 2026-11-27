"""Native degree-first coloring, stack reservations and verification of physical homes."""
FRAME = '''
def bpAddressOp(op):
    return jEqual(op,"ref.load") or jEqual(op,"ref.store") or jEqual(op,"borrow.read") or jEqual(op,"borrow.write") or jEqual(op,"array.read") or jEqual(op,"array.write") or jEqual(op,"record.field") or jEqual(op,"port.write")

def bpOwners(fn):
    owners={}
    for b in values(jGet(fn,"blocks")):
        for i in range(jLen(jGet(b,"operations"))+1):
            n=bpPoint(b,i)
            if bpAddressOp(jGet(n,"opcode")):
                o=jAt(jGet(n,"operands"),0)
                t=jGet(o,"type")
                if not jGet(t,"ref") and not jGet(t,"place"):
                    jPut(owners,jGet(o,"value"),NULL)
    return owners

def bpReserve(plan,id,kind,sz,al):
    sz=bpMax(1,sz)
    if sz>FRAME_LIMIT:
        return bpFault(3)
    cursor=bpRound(rd(CURSOR)+sz,al)
    if cursor>FRAME_LIMIT:
        return bpFault(3)
    wr(CURSOR,cursor)
    jPut(jGet(plan,"slots"),id,{"kind":kind,"offset":jUint(cursor),"size":jUint(sz),"align":jUint(al)})
    return id

def bpHome(oir,p,v,t,kind):
    slot=bpReserve(p,jStrCat("home:",v),kind,bpSize(oir,t),bpAlign(oir,t))
    jPut(jGet(p,"values"),v,{"kind":"stack","slot":slot})
    return 0

def bpInitialHomes(oir,fn,p):
    owners=bpOwners(fn)
    candidates={}
    homes=jGet(p,"values")
    for row in values(jGet(fn,"values")):
        id=jGet(row,"id")
        t=jGet(row,"type")
        d=jGet(row,"definition")
        if jEqual(jGet(d,"kind"),"literal"):
            jPut(homes,id,{"kind":"literal","value":jGet(d,"literal")})
        elif jGet(owners,id) or bpIndirect(oir,t):
            bpHome(oir,p,id,t,"owner" if jGet(owners,id) else "value")
        elif jEqual(t,"Unit"):
            jPut(homes,id,{"kind":"unit"})
        else:
            jPut(candidates,id,NULL)
    return candidates

def bpDegrees(w,candidates):
    deg={}
    for v in keys(candidates):
        n=0
        for neighbor in keys(jGet(jGet(w,"graph"),v)):
            if jGet(candidates,neighbor):
                n=n+1
        jPut(deg,v,jUint(n))
    return deg

def bpNext(degrees):
    best=0
    d=0
    for v in keys(degrees):
        vd=jNum(jGet(degrees,v))
        if not best or vd>d or (vd==d and jCmp(v,best)==1):
            best=v
            d=vd
    return best

def bpColorOne(oir,w,p,id):
    used={}
    homes=jGet(p,"values")
    for neighbor in keys(jGet(jGet(w,"graph"),id)):
        loc=jGet(homes,neighbor)
        reg=jGet(loc,"reg")
        if reg:
            jPut(used,reg,NULL)
    for i in range(5):
        color=bpColor(i)
        if not jGet(used,color):
            jPut(homes,id,{"kind":"reg","reg":color})
            return 0
    bpHome(oir,p,id,jGet(jGet(jGet(w,"values"),id),"type"),"spill")
    return 0

def bpColorAll(oir,fn,w,p):
    degrees=bpDegrees(w,bpInitialHomes(oir,fn,p))
    while jLen(degrees):
        if rd(FAULT):
            return 0
        id=bpNext(degrees)
        bpColorOne(oir,w,p,id)
        jDel(degrees,id)
    return 1

def bpLocalStorage(oir,fn,p):
    outgoing=0
    for b in values(jGet(fn,"blocks")):
        for i in range(jLen(jGet(b,"operations"))+1):
            n=bpPoint(b,i)
            op=jGet(n,"opcode")
            if jEqual(op,"stack.place"):
                v=jGet(n,"result")
                t=jGet(jGet(n,"type"),"place")
                slot=bpReserve(p,jStrCat("storage:",v),"storage",bpSize(oir,t),bpAlign(oir,t))
                jPut(jGet(p,"objects"),v,slot)
            elif jEqual(op,"port.emit034") and jGet(p,"ioTemp")==NULL:
                jPut(p,"ioTemp",bpReserve(p,"io:emit034","port",2,2))
            elif jEqual(op,"call"):
                callee=bpFind(oir,jGet(n,"callee"))
                sig=bpAbi(oir,jGet(callee,"signature"))
                outgoing=bpMax(outgoing,jNum(jGet(sig,"stackBytes")))
    jPut(p,"outgoingBytes",jUint(outgoing))
    return outgoing

def bpEdgeSlots(oir,fn,w,p):
    required={}
    limit=0
    for e in values(jGet(fn,"edges")):
        row=[]
        args=jGet(e,"arguments")
        limit=bpMax(limit,jLen(args))
        for i in range(jLen(args)):
            v=jAt(args,i)
            t=jGet(jGet(jGet(w,"values"),v),"type")
            if jEqual(t,"Unit"):
                jPush(row,NULL)
            else:
                id=jStrCat("edge:",jNumStr(i))
                prev=jGet(required,id)
                size=bpMax(bpSize(oir,t),jNum(jGet(prev,"size")))
                align=bpMax(bpAlign(oir,t),jNum(jGet(prev,"align")))
                jPut(required,id,{"size":jUint(size),"align":jUint(align)})
                jPush(row,id)
        jPut(jGet(p,"edgeTemps"),jGet(e,"id"),row)
    for i in range(limit):
        id=jStrCat("edge:",jNumStr(i))
        row=jGet(required,id)
        if row:
            bpReserve(p,id,"edge",jNum(jGet(row,"size")),jNum(jGet(row,"align")))
    return 0

def bpPointerHomes(oir,fn,p):
    sig=jGet(fn,"signature")
    for param in values(jGet(sig,"parameters")):
        if bpIndirect(oir,jGet(param,"type")):
            id=jGet(param,"id")
            slot=bpReserve(p,jStrCat("incoming:",id),"incoming-pointer",8,8)
            jPut(jGet(p,"incomingPointers"),id,slot)
    calling=bpAbi(oir,sig)
    jPut(p,"abi",calling)
    if jEqual(jGet(calling,"result"),"hidden"):
        jPut(p,"hiddenResult",bpReserve(p,"result:pointer","result-pointer",8,8))
    return 0

def bpSavedHomes(p,outgoing):
    homes=jGet(p,"values")
    used={}
    for v in keys(homes):
        reg=jGet(jGet(homes,v),"reg")
        if reg:
            jPut(used,reg,NULL)
    for i in range(5):
        reg=bpColor(i)
        if jGet(used,reg):
            slot=bpReserve(p,jStrCat("save:",reg),"callee-save",8,8)
            jPut(jGet(p,"saved"),reg,slot)
    frame=bpRound(rd(CURSOR)+outgoing,16)
    if frame>FRAME_LIMIT:
        return bpFault(3)
    jPut(p,"frameBytes",jUint(frame))
    return 1

def bpBits(sz):
    if sz<=536870911:
        return jUint(sz*8)
    source=jNumStr(sz)
    n=jLen(source)
    dest=jAlloc(n+1)
    if not dest:
        return 0
    i=n
    carry=0
    while i:
        digit=(cell(jNum(source),i-1)-48)*8+carry
        carry=0
        while digit>=10:
            digit=digit-10
            carry=carry+1
        save(dest,i,48+digit)
        i=i-1
    if carry:
        wr(dest,48+carry)
        return bjWide(jNode(STRING,dest,n+1))
    return bjWide(jNode(STRING,dest+1,n))

def bpValueInfo(oir,fn,w,p):
    for row in values(jGet(fn,"values")):
        v=jGet(row,"id")
        t=jGet(row,"type")
        span=jGet(jGet(w,"ranges"),v)
        if not span:
            span=[]
        rep="address" if (jGet(t,"ref") or jGet(t,"place")) else ("object" if bpIndirect(oir,t) else "unsigned")
        jPut(jGet(p,"valueInfo"),v,{"type":t,"bits":bpBits(bpSize(oir,t)),"definition":jGet(row,"definition"),"ranges":span,"representation":rep})
    return 0

def bpPlan(oir,fn):
    wr(CURSOR,0)
    wr(WORK,rd(BUDGET))
    w=bpLive(oir,fn)
    if rd(FAULT):
        return 0
    p={"values":{},"valueInfo":{},"liveness":jGet(w,"liveness"),"acrossCalls":jGet(w,"calls"),"interference":{},"slots":{},"objects":{},"edgeTemps":{},"saved":{},"hiddenResult":NULL,"incomingPointers":{},"ioTemp":NULL}
    for v in keys(jGet(w,"graph")):
        jPut(jGet(p,"interference"),v,bpKeys(jGet(jGet(w,"graph"),v)))
    bpColorAll(oir,fn,w,p)
    out=bpLocalStorage(oir,fn,p)
    bpEdgeSlots(oir,fn,w,p)
    bpPointerHomes(oir,fn,p)
    bpSavedHomes(p,out)
    bpValueInfo(oir,fn,w,p)
    return p
'''

VERIFY = '''
def bpRegAllowed(reg):
    for i in range(5):
        if jEqual(bpColor(i),reg):
            return 1
    return 0

def bpSlotsValid(p):
    frame=jNum(jGet(p,"frameBytes"))
    out=jNum(jGet(p,"outgoingBytes"))
    if frame>FRAME_LIMIT or out>frame or bpRound(frame,16)!=frame:
        return 0
    slots=jGet(p,"slots")
    if not bpWork(jLen(slots)*jLen(slots)):
        return 0
    intervals=[]
    for id in keys(slots):
        s=jGet(slots,id)
        if jLen(s)!=4 or jKind(jGet(s,"size"))!=UINT or jKind(jGet(s,"align"))!=UINT or jKind(jGet(s,"offset"))!=UINT:
            return 0
        off=jNum(jGet(s,"offset"))
        sz=jNum(jGet(s,"size"))
        al=jNum(jGet(s,"align"))
        if not sz or off<sz or off>frame-out or (al!=1 and al!=2 and al!=4 and al!=8 and al!=16):
            return 0
        if bpRound(off,al)!=off:
            return 0
        jPush(intervals,[jUint(off-sz),jUint(off)])
    end=0
    for span in values(jOrder(intervals)):
        if jNum(jAt(span,0))<end:
            return 0
        end=jNum(jAt(span,1))
    return 1

def bpValidatePlan(oir,fn,p):
    wr(WORK,rd(BUDGET))
    if jKind(p)!=OBJECT or jLen(p)!=15 or jKind(jGet(p,"frameBytes"))!=UINT or jKind(jGet(p,"outgoingBytes"))!=UINT:
        return 0
    for name in values(["values","valueInfo","liveness","acrossCalls","interference","slots","objects","edgeTemps","saved","incomingPointers"]):
        if jKind(jGet(p,name))!=OBJECT:
            return 0
    if not jGet(p,"hiddenResult") or not jGet(p,"ioTemp"):
        return 0
    if not bpSlotsValid(p) or not jEqual(jGet(p,"abi"),bpAbi(oir,jGet(fn,"signature"))):
        return 0
    w=bpLive(oir,fn)
    homes=jGet(p,"values")
    if rd(FAULT) or jLen(homes)!=jLen(jGet(fn,"values")):
        return 0
    if not jEqual(jGet(w,"liveness"),jGet(p,"liveness")) or not jEqual(jGet(w,"calls"),jGet(p,"acrossCalls")):
        return 0
    for v in keys(jGet(w,"graph")):
        neighbors=jGet(jGet(w,"graph"),v)
        if not jEqual(bpKeys(neighbors),jGet(jGet(p,"interference"),v)):
            return 0
        h=jGet(homes,v)
        if jEqual(jGet(h,"kind"),"reg"):
            reg=jGet(h,"reg")
            if not bpRegAllowed(reg) or not jGet(jGet(p,"slots"),jGet(jGet(p,"saved"),reg)):
                return 0
            for other in keys(neighbors):
                if jEqual(reg,jGet(jGet(homes,other),"reg")):
                    return 0
        elif not jEqual(jGet(h,"kind"),"stack") or not jGet(jGet(p,"slots"),jGet(h,"slot")):
            return 0
    if jLen(jGet(p,"interference"))!=jLen(jGet(w,"graph")):
        return 0
    return bpRoleValidation(oir,fn,w,p)
'''
