"""Core0 projection of existing W2 certificates into half-open operational accesses."""
MEMORY = '''
def boRoot(ref):
    if jGet(ref,"block"):
        return jStrCat(jStrCat(jStrCat("block:",jGet(ref,"block")),"/"),jGet(ref,"param"))
    if jGet(ref,"param"):
        return jStrCat("param:",jGet(ref,"param"))
    if jGet(ref,"node"):
        return jStrCat("node:",jGet(ref,"node"))
    return 0

def boBase(root):
    if jPrefix(root,"node:"):
        return jStrCat("@",bSlice(root,5,jLen(root)-5))
    return jStrCat("@",root)

def boAccess(event,region,root,lo,hi,mode,when):
    if not region or not root:
        return boStop(InvalidDependency)
    return boAdd(jGet(event,"access"),[region,root,lo,hi,mode,when])

def boPlace(event,place,mode,when):
    if not place or jGet(place,"invalid"):
        return 0
    span=jGet(place,"range")
    lo=jAt(span,0) if span else 0
    hi=jAt(span,1) if span else 0
    return boAccess(event,jGet(place,"region"),jGet(place,"root"),lo if lo else "",hi if hi else "",mode,when)

def boLocations(event,states,keys,root,mode):
    if not root:
        return 0
    for k in values(keys):
        st=jGet(states,k)
        place=jGet(jGet(st,"rights"),root)
        if place:
            boPlace(event,place,"right-use" if jEqual(mode,"use") else mode,"always")
        else:
            boAccess(event,boBase(root),root,"","",mode,"always")
    return 0

def boRootRegion(root,states,after,before):
    for name in values([after,before]):
        for k in values(name):
            rights=jGet(jGet(states,k),"rights")
            for place in values(rights):
                if jEqual(jGet(place,"root"),root):
                    return jGet(place,"region")
    return boBase(root)

def boWriters(ev,node,states,before,after,guard):
    name=jGet(jGet(node,"origin"),"node")
    for k in values(after):
        st=jGet(states,k)
        writes=jGet(st,"reachingWrites")
        for root in keys(writes):
            if not jPrefix(root,"region:") and boHas(jGet(writes,root),name):
                region=boRootRegion(root,states,[k],before)
                boAccess(ev,region,root,"","","write",guard)
    return 0

def boInputRights(ev,node,states,before):
    for item in values(jGet(node,"operands")):
        id=jGet(item,"value")
        if not jPrefix(id,"lit:"):
            value=jGet(rd(BO_VALUES),id)
            d=jGet(value,"definition")
            k=jGet(d,"kind")
            if jEqual(k,"operation"):
                n=jGet(d,"node")
                root=jStrCat("node:",bSlice(n,3,jLen(n)-3))
            elif jEqual(k,"block"):
                root=jStrCat(jStrCat(jStrCat("block:",jGet(d,"block")),"/"),jGet(d,"name"))
            else:
                root=jStrCat("param:",jGet(d,"name"))
            boLocations(ev,states,before,root,"use")
    return 0

def boReadWitnesses(ev,cert,guard):
    for witness in values(jGet(cert,"reads")):
        place=jGet(witness,"place")
        boPlace(ev,place,"read",guard)
        for w in values(jGet(witness,"reachingWrites")):
            boAdd(jGet(ev,"writers"),[jStrCat("op:",w),jGet(place,"region")])
    return 0

def boLiveRights(ev,node,states,cert,guard):
    args=jGet(node,"args")
    name=jGet(jGet(node,"origin"),"node")
    op=jGet(node,"opcode")
    before=jGet(cert,"before")
    after=jGet(cert,"after")
    first=boRoot(jAt(args,0))
    boInputRights(ev,node,states,before)
    boReadWitnesses(ev,cert,guard)
    if jEqual(op,"stack.place"):
        boLocations(ev,states,after,jStrCat("node:",name),"allocate")
    if jEqual(op,"ref.store"):
        boLocations(ev,states,before,first,"write")
        if jEqual(jGet(jGet(jAt(jGet(node,"operands"),1),"type"),"ref"),"write"):
            boLocations(ev,states,before,boRoot(jAt(args,1)),"move")
    if jEqual(op,"borrow.read") or jEqual(op,"borrow.write") or jEqual(op,"borrow.end") or jEqual(op,"move"):
        mode="move"
        if jEqual(op,"borrow.read"):
            mode="borrow-read"
        elif jEqual(op,"borrow.write"):
            mode="borrow-write"
        elif jEqual(op,"borrow.end"):
            mode="release"
        boLocations(ev,states,before,first,mode)
    if jEqual(op,"call"):
        ops=jGet(node,"operands")
        for i in range(jLen(ops)):
            typ=jGet(jAt(ops,i),"type")
            mode=jGet(typ,"ref")
            if mode:
                boLocations(ev,states,before,boRoot(jAt(jAt(args,2),i)),jStrCat("lend-",mode))
    if jEqual(op,"call") or jEqual(op,"array.write"):
        boWriters(ev,node,states,before,after,guard)
    return 0

def boCertExits(ev,cert,states):
    for ex in values(jGet(cert,"exits")):
        guard="error-return" if jEqual(jGet(ex,"kind"),"errorReturn") else "always"
        for id in values(jGet(ex,"closed")):
            for k in values(jGet(cert,"before")):
                for loan in values(jGet(jGet(states,k),"loans")):
                    if jEqual(jGet(loan,"id"),id):
                        boPlace(ev,jGet(loan,"right"),"release-on-exit",guard)
    return 0

def boAccessView(ev):
    out=[]
    for a in values(jOrder(jGet(ev,"access"))):
        lo=jAt(a,2)
        span=[lo,jAt(a,3)] if jLen(lo) else NIL
        jPush(out,{"region":jAt(a,0),"root":jAt(a,1),"mode":jAt(a,4),"range":span,"when":jAt(a,5)})
    return out

def boEvent(n):
    op=jGet(n,"opcode")
    cb=jGet(n,"callBoundary")
    cert=jGet(n,"memory")
    ev={"id":jGet(n,"id"),"op":op,"access":[],"writers":[],"ports":[]}
    errors=jLen(jGet(n,"errors")) or jLen(jGet(cb,"errors"))
    jPut(ev,"errors",jBool(errors!=0))
    jPut(ev,"halts",jBool(jLen(jGet(n,"halts"))!=0))
    jPut(ev,"stop",jBool(jPrefix(op,"port.") or jNum(jGet(cb,"mayNotReturn"))))
    jPut(ev,"publish",jBool(jEqual(op,"return") or jEqual(op,"return.unit") or jEqual(op,"result.propagate")))
    jPut(ev,"live",jBool(cert!=NIL))
    for e in values(jGet(n,"effects")):
        if jEqual(jGet(e,"kind"),"Emit"):
            boAdd(jGet(ev,"ports"),jGet(e,"port"))
    return ev

def boUpperEffects(ev,n,guard):
    for e in values(jGet(n,"effects")):
        kind=jGet(e,"kind")
        if jEqual(kind,"Read") or jEqual(kind,"Write"):
            mode="read" if jEqual(kind,"Read") else "write"
            region=jGet(e,"region")
            found=0
            for a in values(jGet(ev,"access")):
                if jEqual(jAt(a,0),region) and jEqual(jAt(a,4),mode):
                    found=1
            if not found:
                boAccess(ev,region,"*","","",mode,guard)
    return 0

def boFacts(f,n):
    ev=boEvent(n)
    cert=jGet(n,"memory")
    if cert==NIL:
        return ev
    op=jGet(n,"opcode")
    guard="Ok" if jEqual(op,"array.read") or jEqual(op,"array.write") else "always"
    states=jGet(jGet(f,"memory"),"states")
    boLiveRights(ev,n,states,cert,guard)
    boUpperEffects(ev,n,guard)
    boCertExits(ev,cert,states)
    return ev

def boFeasible(term,edge):
    arm=jGet(edge,"arm")
    found=0
    for e in values(jGet(jGet(term,"memory"),"edges")):
        if jEqual(jGet(e,"target"),jGet(edge,"to")):
            found=1
            break
    if not found:
        return 0
    op=jGet(term,"opcode")
    if jEqual(op,"array.read") or jEqual(op,"array.write"):
        t=jGet(jAt(jGet(term,"operands"),0),"type")
        if jGet(t,"ref"):
            t=jGet(t,"to")
        elif jGet(t,"place"):
            t=jGet(t,"place")
        length=jNum(jGet(t,"array"))
        known=jGet(jAt(jGet(term,"args"),1),"u32")
        if known:
            return jEqual(arm,"Ok" if jNum(known)<length else "Bounds")
        if not length:
            return jEqual(arm,"Bounds")
    return 1

def boReadonly(m):
    return jEqual(m,"read") or jEqual(m,"use") or jEqual(m,"right-use") or jEqual(m,"borrow-read") or jEqual(m,"lend-read")

def boRights(m):
    return jEqual(m,"allocate") or jEqual(m,"move") or jEqual(m,"write") or jEqual(m,"borrow-read") or jEqual(m,"borrow-write") or jEqual(m,"release") or jEqual(m,"release-on-exit")

def boLessDecimal(a,b):
    if jLen(a)!=jLen(b):
        return jLen(a)<jLen(b)
    return jCmp(a,b)==1

def boOverlap(a,b):
    if not jEqual(jAt(a,0),jAt(b,0)):
        return 0
    if not jEqual(jAt(a,1),jAt(b,1)):
        return not jPrefix(jAt(a,0),"@")
    if not jLen(jAt(a,2)) or not jLen(jAt(b,2)):
        return 1
    return boLessDecimal(jAt(a,2),jAt(b,3)) and boLessDecimal(jAt(b,2),jAt(a,3))

def boConflict(a,b):
    if not boOverlap(a,b):
        return 0
    l=jAt(a,4)
    r=jAt(b,4)
    if boReadonly(l) and boReadonly(r):
        return 0
    if jEqual(l,"right-use") or jEqual(r,"right-use"):
        other=r if jEqual(l,"right-use") else l
        if not jEqual(other,"allocate") and not jEqual(other,"move") and not jEqual(other,"release") and not jEqual(other,"release-on-exit"):
            return 0
    if jEqual(r,"write"):
        if jEqual(l,"read") or jEqual(l,"use") or jEqual(l,"lend-read"):
            return "write-after-read"
        if jEqual(l,"write"):
            return "write-after-write"
    if jEqual(l,"write") and (jEqual(r,"read") or jEqual(r,"use") or jEqual(r,"lend-read")):
        return "read-after-write"
    return "rights-or-storage-order"
'''
