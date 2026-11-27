"""Detached obligations for frame roles, typed storage, parallel copies and call ABI."""
ROLES = '''
def bpUseSlot(p,seen,slot,role,n,a,shared):
    s=jGet(jGet(p,"slots"),slot)
    if not s or (not shared and jGet(seen,slot)):
        return 0
    if not jEqual(jGet(s,"kind"),role) or jNum(jGet(s,"size"))<bpMax(1,n) or jNum(jGet(s,"align"))<a:
        return 0
    jPut(seen,slot,NULL)
    return 1

def bpValueRoles(oir,fn,w,p,seen,regs):
    info={"valueInfo":{}}
    bpValueInfo(oir,fn,w,info)
    if not jEqual(jGet(info,"valueInfo"),jGet(p,"valueInfo")):
        return 0
    owners=bpOwners(fn)
    for row in values(jGet(fn,"values")):
        v=jGet(row,"id")
        t=jGet(row,"type")
        d=jGet(row,"definition")
        h=jGet(jGet(p,"values"),v)
        if jEqual(jGet(d,"kind"),"literal"):
            if not jEqual(h,{"kind":"literal","value":jGet(d,"literal")}):
                return 0
        elif jEqual(jGet(h,"kind"),"stack"):
            which="owner" if jGet(owners,v) else ("value" if bpIndirect(oir,t) else "spill")
            if jLen(h)!=2 or not bpUseSlot(p,seen,jGet(h,"slot"),which,bpSize(oir,t),bpAlign(oir,t),0):
                return 0
        elif jEqual(t,"Unit") and not jGet(owners,v):
            if not jEqual(h,{"kind":"unit"}):
                return 0
        else:
            reg=jGet(h,"reg")
            if jLen(h)!=2 or jGet(owners,v) or bpIndirect(oir,t) or not jEqual(jGet(h,"kind"),"reg") or not bpRegAllowed(reg):
                return 0
            jPut(regs,reg,NULL)
    return 1

def bpTouchRoles(oir,fn,p,seen):
    objects=jGet(p,"objects")
    count=0
    port=0
    outgoing=0
    for b in values(jGet(fn,"blocks")):
        for i in range(jLen(jGet(b,"operations"))+1):
            n=bpPoint(b,i)
            op=jGet(n,"opcode")
            if jEqual(op,"stack.place"):
                t=jGet(jGet(n,"type"),"place")
                if not bpUseSlot(p,seen,jGet(objects,jGet(n,"result")),"storage",bpSize(oir,t),bpAlign(oir,t),0):
                    return 0
                count=count+1
            elif jEqual(op,"call"):
                sig=jGet(bpFind(oir,jGet(n,"callee")),"signature")
                outgoing=bpMax(outgoing,jNum(jGet(bpAbi(oir,sig),"stackBytes")))
            elif jEqual(op,"port.emit034"):
                port=1
    if jLen(objects)!=count or jNum(jGet(p,"outgoingBytes"))!=outgoing:
        return 0
    return bpUseSlot(p,seen,jGet(p,"ioTemp"),"port",2,2,0) if port else jGet(p,"ioTemp")==NULL

def bpBoundaryRoles(oir,fn,p,seen,regs):
    saved=jGet(p,"saved")
    if jLen(regs)!=jLen(saved):
        return 0
    for reg in keys(regs):
        if not bpUseSlot(p,seen,jGet(saved,reg),"callee-save",8,8,0):
            return 0
    sig=jGet(fn,"signature")
    incoming=jGet(p,"incomingPointers")
    count=0
    for param in values(jGet(sig,"parameters")):
        if bpIndirect(oir,jGet(param,"type")):
            count=count+1
            if not bpUseSlot(p,seen,jGet(incoming,jGet(param,"id")),"incoming-pointer",8,8,0):
                return 0
    if count!=jLen(incoming):
        return 0
    hidden=jGet(p,"hiddenResult")
    return bpUseSlot(p,seen,hidden,"result-pointer",8,8,0) if bpIndirect(oir,jGet(sig,"result")) else hidden==NULL

def bpEdgeRoles(oir,fn,w,p,seen):
    temps=jGet(p,"edgeTemps")
    edges=jGet(fn,"edges")
    if jLen(temps)!=jLen(edges):
        return 0
    for e in values(edges):
        row=jGet(temps,jGet(e,"id"))
        args=jGet(e,"arguments")
        if jKind(row)!=ARRAY or jLen(row)!=jLen(args):
            return 0
        distinct={}
        for i in range(jLen(args)):
            v=jAt(args,i)
            t=jGet(jGet(jGet(w,"values"),v),"type")
            slot=jAt(row,i)
            if jEqual(t,"Unit"):
                if slot!=NULL:
                    return 0
            else:
                if jGet(distinct,slot) or not bpUseSlot(p,seen,slot,"edge",bpSize(oir,t),bpAlign(oir,t),1):
                    return 0
                jPut(distinct,slot,NULL)
    return 1

def bpRoleValidation(oir,fn,w,p):
    seen={}
    used={}
    if not bpValueRoles(oir,fn,w,p,seen,used) or not bpTouchRoles(oir,fn,p,seen):
        return 0
    if not bpBoundaryRoles(oir,fn,p,seen,used) or not bpEdgeRoles(oir,fn,w,p,seen):
        return 0
    return jLen(seen)==jLen(jGet(p,"slots"))
'''
