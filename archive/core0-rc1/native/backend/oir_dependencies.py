"""Core0 path ordering with separate memory, error, effect and publication relations."""
DEPENDENCIES = '''
def boOrderEdge(groups,cat,fromid,reason,resource,span):
    return boAdd(jGet(groups,cat),[fromid,reason,resource,span])

def boInitial(ev):
    g={"memory":[],"error":[],"effect":[],"publication":[]}
    if not jNum(jGet(ev,"live")):
        return g
    for a in values(jGet(ev,"access")):
        r=jAt(a,0)
        mode=jAt(a,4)
        if not jPrefix(r,"@") and (jEqual(mode,"read") or jEqual(mode,"write") or jEqual(mode,"borrow-write") or jEqual(mode,"borrow-read")):
            boOrderEdge(g,"memory","$entry","region-entry",r,"entry")
    if jNum(jGet(ev,"errors")):
        boOrderEdge(g,"error","$entry","checked-outcome","Result","entry")
    for port in values(jGet(ev,"ports")):
        boOrderEdge(g,"effect","$entry","port-entry",port,"entry")
    if jNum(jGet(ev,"halts")):
        boOrderEdge(g,"publication","$entry","may-halt","completion","entry")
    if jNum(jGet(ev,"publish")):
        boOrderEdge(g,"publication","$entry","return-context","completion","entry")
    return g

def boActive(a,arm):
    return jEqual(arm,"*") or jEqual(jAt(a,5),"always") or jEqual(jAt(a,5),arm)

def boReadVisible(ev,arm,mode):
    for a in values(jGet(ev,"access")):
        if not jPrefix(jAt(a,0),"@") and jEqual(jAt(a,4),mode) and boActive(a,arm):
            return 1
    return 0

def boHasRights(ev,arm):
    for a in values(jGet(ev,"access")):
        if boRights(jAt(a,4)) and boActive(a,arm):
            return 1
    return 0

def boStopping(ev):
    return jNum(jGet(ev,"errors")) or jNum(jGet(ev,"halts")) or jNum(jGet(ev,"stop"))

def boVisibleOrder(g,ev,prior,arm,span):
    id=jGet(prior,"id")
    p=jGet(prior,"ports")
    q=jGet(ev,"ports")
    pv=jLen(p) or boReadVisible(prior,arm,"write")
    qv=jLen(q) or boReadVisible(ev,"*","write")
    ps=boStopping(prior)
    qs=boStopping(ev)
    if (ps and (qs or qv)) or (pv and qs):
        boOrderEdge(g,"error",id,"outcome-order","Result",span)
    if pv and qv:
        boOrderEdge(g,"effect",id,"observable-order","boundary",span)
    for port in values(p):
        if boHas(q,port):
            boOrderEdge(g,"effect",id,"port-order",port,span)
    return 0

def boContinuation(g,ev,prior,arm,span):
    id=jGet(prior,"id")
    p=jGet(prior,"ports")
    q=jGet(ev,"ports")
    pr=boReadVisible(prior,arm,"read")
    qr=boReadVisible(ev,"*","read")
    ph=jNum(jGet(prior,"halts")) or jNum(jGet(prior,"stop"))
    qh=jNum(jGet(ev,"halts")) or jNum(jGet(ev,"stop"))
    if (pr and qh) or (qr and ph):
        boOrderEdge(g,"error",id,"read-at-possible-stop","continuation",span)
    if (pr and jLen(q)) or (qr and jLen(p)):
        boOrderEdge(g,"effect",id,"read-at-port","boundary",span)
    return 0

def boPublication(g,ev,prior,arm,span):
    id=jGet(prior,"id")
    ph=jNum(jGet(prior,"halts")) or jNum(jGet(prior,"stop"))
    qh=jNum(jGet(ev,"halts")) or jNum(jGet(ev,"stop"))
    rights=boHasRights(prior,arm)
    if (rights and qh) or (ph and boHasRights(ev,"*")):
        boOrderEdge(g,"publication",id,"state-at-possible-stop","completion",span)
    if jNum(jGet(ev,"publish")) and (jLen(jGet(prior,"ports")) or boReadVisible(prior,arm,"write") or boReadVisible(prior,arm,"read") or boStopping(prior) or rights):
        boOrderEdge(g,"publication",id,"publish-after","completion",span)
    return 0

def boConsider(g,ev,prior,arm,span):
    if not boSpend(1+jLen(jGet(prior,"access"))*jLen(jGet(ev,"access"))):
        return 0
    id=jGet(prior,"id")
    for a in values(jGet(prior,"access")):
        if boActive(a,arm):
            for b in values(jGet(ev,"access")):
                reason=boConflict(a,b)
                if reason:
                    boOrderEdge(g,"memory",id,reason,jAt(b,0),span)
    for wr in values(jGet(ev,"writers")):
        if jEqual(jAt(wr,0),id) and (not jEqual(arm,"Bounds") or not jEqual(jGet(prior,"op"),"array.write")):
            boOrderEdge(g,"memory",id,"reaching-write",jAt(wr,1),span)
    boVisibleOrder(g,ev,prior,arm,span)
    boContinuation(g,ev,prior,arm,span)
    return boPublication(g,ev,prior,arm,span)

def boWireGroups(groups,ev,deps):
    for key in keys(groups):
        rows=[]
        for t in values(jOrder(jGet(groups,key))):
            jPush(rows,{"from":jAt(t,0),"kind":jAt(t,1),"resource":jAt(t,2),"span":jAt(t,3)})
        jPut(deps,key,rows)
    for writer in values(jGet(ev,"writers")):
        ok=0
        for t in values(jGet(groups,"memory")):
            if jEqual(jAt(t,0),jAt(writer,0)) and jEqual(jAt(t,1),"reaching-write") and jEqual(jAt(t,2),jAt(writer,1)):
                ok=1
                break
        if not ok:
            return boStop(InvalidDependency)
    return 0

def boCollect(f,all,mutable,writers):
    for block in values(jGet(f,"blocks")):
        for node in values(boPoints(block)):
            ev=boFacts(f,node)
            jPut(all,jGet(node,"id"),ev)
            for a in values(jGet(ev,"access")):
                if not boReadonly(jAt(a,4)):
                    jPut(mutable,jAt(a,0),NIL)
            for d in values(jGet(ev,"writers")):
                jPut(writers,jAt(d,0),NIL)
    return 0

def boRelevant(ev,mutable,writers):
    if not jNum(jGet(ev,"live")):
        return 0
    if boStopping(ev) or jLen(jGet(ev,"ports")) or boReadVisible(ev,"*","read") or jGet(writers,jGet(ev,"id")):
        return 1
    for a in values(jGet(ev,"access")):
        if jGet(mutable,jAt(a,0)):
            return 1
    return 0

def boNetwork(f):
    all={}
    mutable={}
    writers={}
    vals={}
    for v in values(jGet(f,"values")):
        jPut(vals,jGet(v,"id"),v)
    wr(BO_VALUES,vals)
    boCollect(f,all,mutable,writers)
    for ev in values(all):
        jPut(ev,"relevant",jBool(boRelevant(ev,mutable,writers)))
    return all

def boPushHistory(incoming,old,block,arm,all):
    orig=jLen(incoming)
    for pair in values(old):
        boAdd(incoming,pair)
    term=jGet(block,"terminator")
    for n in values(boPoints(block)):
        id=jGet(n,"id")
        if jNum(jGet(jGet(all,id),"relevant")):
            boAdd(incoming,[id,arm if n==term else "*"])
    return jLen(incoming)!=orig

def boPropagate(f,all,ins,work,id):
    b=boById(jGet(f,"blocks"),id)
    for edge in values(jGet(f,"edges")):
        if not jEqual(jGet(edge,"from"),id) or not boFeasible(jGet(b,"terminator"),edge):
            continue
        dest=jGet(edge,"to")
        old=jGet(ins,dest)
        current=boList(ins,dest)
        if not boSpend(1+jLen(jGet(ins,id))+jLen(jGet(b,"operations"))):
            return 0
        changed=boPushHistory(current,jGet(ins,id),b,jGet(edge,"arm"),all)
        if not old or changed:
            jPush(work,dest)
    return 0

def boForward(f,all):
    ins={}
    work=[jGet(f,"entry")]
    cursor=0
    while cursor<jLen(work):
        boPropagate(f,all,ins,work,jAt(work,cursor))
        if rd(FAULT):
            return 0
        cursor=cursor+1
    return ins

def boPredecessors(f,all,seen,pending,ans,target):
    for edge in values(jGet(f,"edges")):
        if not jEqual(jGet(edge,"to"),target):
            continue
        origin=jGet(edge,"from")
        arm=jGet(edge,"arm")
        pair=[origin,arm]
        if boHas(seen,pair):
            continue
        b=boById(jGet(f,"blocks"),origin)
        if boFeasible(jGet(b,"terminator"),edge):
            if not boSpend(1+jLen(jGet(b,"operations"))):
                return 0
            boAdd(seen,pair)
            boPushHistory(ans,0,b,arm,all)
            jPush(pending,origin)
    return 0

def boBackward(f,all,bid):
    seen=[]
    pending=[bid]
    ans=[]
    cursor=0
    while cursor<jLen(pending):
        boPredecessors(f,all,seen,pending,ans,jAt(pending,cursor))
        if rd(FAULT):
            return 0
        cursor=cursor+1
    return ans

def boObligations(ev,all,history,prefix):
    groups=boInitial(ev)
    if jNum(jGet(ev,"live")):
        for pair in values(history):
            boConsider(groups,ev,jGet(all,jAt(pair,0)),jAt(pair,1),"path")
        for prev in values(prefix):
            boConsider(groups,ev,prev,"*","block")
    return groups

def boPointProof(n,ev,groups,verify):
    access=boAccessView(ev)
    dep=jGet(n,"dependencies")
    out={} if verify else dep
    boWireGroups(groups,ev,out)
    if verify:
        if not jEqual(access,jGet(n,"accesses")):
            return boStop(InvalidDependency)
        for group in keys(out):
            if not jEqual(jGet(out,group),jGet(dep,group)):
                return boStop(InvalidDependency)
    else:
        jPut(n,"accesses",access)
    return 0

def boDecorateBlock(b,all,history,verify):
    prefix=[]
    for n in values(boPoints(b)):
        ev=jGet(all,jGet(n,"id"))
        boPointProof(n,ev,boObligations(ev,all,history,prefix),verify)
        if jNum(jGet(ev,"relevant")):
            jPush(prefix,ev)
        if rd(FAULT):
            return 0
    return 0

def boDecorate(f,verify):
    all=boNetwork(f)
    ins=0
    if not verify:
        ins=boForward(f,all)
    for b in values(jGet(f,"blocks")):
        bid=jGet(b,"id")
        history=boBackward(f,all,bid) if verify else jGet(ins,bid)
        boDecorateBlock(b,all,history,verify)
        if rd(FAULT):
            return 0
    return 0
'''
