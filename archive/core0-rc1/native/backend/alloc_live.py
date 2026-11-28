"""Native dataflow and interference for W4's existing callee-saved GPR class."""
LIVE = '''
def bpKeys(set):
    arr=[]
    for id in keys(set):
        jPush(arr,id)
    return jOrder(arr)

def bpUnion(dst,src):
    for v in keys(src):
        jPut(dst,v,NULL)
    return dst

def bpExcept(dst,excepts):
    for v in keys(excepts):
        jDel(dst,v)
    return dst

def bpMemberMap(src,active):
    result={}
    for item in values(src):
        if jGet(active,item):
            jPut(result,item,NULL)
    return result

def bpInputs(n,active):
    inputs={}
    for op in values(jGet(n,"operands")):
        id=jGet(op,"value")
        if jGet(active,id):
            jPut(inputs,id,NULL)
    return inputs

def bpPoint(b,i):
    ops=jGet(b,"operations")
    return jAt(ops,i) if i<jLen(ops) else jGet(b,"terminator")

def bpValueIndex(fn,work):
    active=jGet(work,"active")
    for v in values(jGet(fn,"values")):
        id=jGet(v,"id")
        jPut(jGet(work,"values"),id,v)
        kind=jGet(jGet(v,"definition"),"kind")
        if not jEqual(kind,"literal") and not jEqual(jGet(v,"type"),"Unit"):
            jPut(active,id,NULL)
            jPut(jGet(work,"graph"),id,{})
            jPut(jGet(work,"ranges"),id,[])
            if jEqual(kind,"parameter"):
                jPut(jGet(work,"parameters"),id,NULL)
    return 0

def bpBlockIndex(fn,w):
    active=jGet(w,"active")
    for b in values(jGet(fn,"blocks")):
        bid=jGet(b,"id")
        defs=bpMemberMap(jGet(b,"parameters"),active)
        up={}
        for i in range(jLen(jGet(b,"operations"))+1):
            n=bpPoint(b,i)
            for v in keys(bpInputs(n,active)):
                if not jGet(defs,v):
                    jPut(up,v,NULL)
            out=jGet(n,"result")
            if jGet(active,out):
                jPut(defs,out,NULL)
        row={"uses":up,"kills":defs,"args":{},"payloads":{},"pred":{},"succ":{},"entry":{},"exit":{}}
        jPut(jGet(w,"blocks"),bid,row)
    for e in values(jGet(fn,"edges")):
        src=jGet(e,"from")
        dest=jGet(e,"to")
        r=jGet(jGet(w,"blocks"),src)
        jPut(jGet(r,"succ"),dest,NULL)
        jPut(jGet(jGet(jGet(w,"blocks"),dest),"pred"),src,NULL)
        for v in values(jGet(e,"arguments")):
            if jGet(active,v):
                kind=jGet(jGet(jGet(jGet(w,"values"),v),"definition"),"kind")
                jPut(jGet(r,"payloads" if jEqual(kind,"payload") else "args"),v,NULL)
    return 0

def bpPropagate(w,fn):
    blocks=jGet(fn,"blocks")
    queue=[]
    queued={}
    count=jLen(blocks)
    while count:
        count=count-1
        id=jGet(jAt(blocks,count),"id")
        jPush(queue,id)
        jPut(queued,id,NULL)
    cursor=0
    while cursor<jLen(queue):
        if rd(FAULT):
            return 0
        id=jAt(queue,cursor)
        cursor=cursor+1
        jDel(queued,id)
        r=jGet(jGet(w,"blocks"),id)
        outgoing=jCopy(jGet(r,"args"))
        for v in keys(jGet(r,"succ")):
            entry=jGet(jGet(jGet(w,"blocks"),v),"entry")
            if not bpWork(1+jLen(entry)):
                return 0
            bpUnion(outgoing,entry)
        incoming=bpUnion(bpExcept(jCopy(outgoing),jGet(r,"kills")),jGet(r,"uses"))
        jPut(r,"exit",outgoing)
        if not jEqual(incoming,jGet(r,"entry")):
            jPut(r,"entry",incoming)
            for pred in values(bpKeys(jGet(r,"pred"))):
                if not jGet(queued,pred):
                    jPush(queue,pred)
                    jPut(queued,pred,NULL)
    return 1

def bpConflict(g,a,b):
    if not jEqual(a,b):
        jPut(jGet(g,a),b,NULL)
        jPut(jGet(g,b),a,NULL)
    return 0

def bpSpan(bounds,v,at):
    span=jGet(bounds,v)
    if span:
        jPut(span,"lo",at)
    else:
        jPut(bounds,v,{"lo":at,"hi":at})
    return 0

def bpReversePoint(w,r,n,idx,term,live,bounds):
    inputs=bpInputs(n,jGet(w,"active"))
    outputs={}
    value=jGet(n,"result")
    if jGet(jGet(w,"active"),value):
        jPut(outputs,value,NULL)
    if term:
        bpUnion(outputs,jGet(r,"payloads"))
    if not bpWork(1+jLen(live)+jLen(outputs)*(jLen(live)+jLen(inputs))):
        return 0
    if jEqual(jGet(n,"opcode"),"call"):
        jPut(jGet(w,"calls"),jGet(n,"id"),bpKeys(bpExcept(jCopy(live),outputs)))
    graph=jGet(w,"graph")
    pos=jUint(idx)
    for v in keys(outputs):
        for other in keys(live):
            bpConflict(graph,v,other)
        if jGet(jGet(r,"payloads"),v):
            for other in keys(inputs):
                bpConflict(graph,v,other)
        bpSpan(bounds,v,pos)
    for v in keys(live):
        bpSpan(bounds,v,pos)
    for v in keys(inputs):
        bpSpan(bounds,v,pos)
    bpUnion(bpExcept(live,outputs),inputs)
    return 1

def bpEntryConflict(w,fn,b,live,bounds):
    defs=bpMemberMap(jGet(b,"parameters"),jGet(w,"active"))
    if jEqual(jGet(b,"id"),jGet(fn,"entry")):
        bpUnion(defs,jGet(w,"parameters"))
    g=jGet(w,"graph")
    if not bpWork((jLen(live)+jLen(defs))*jLen(defs)):
        return 0
    neg=bjNegative(1)
    for v in keys(defs):
        for member in keys(live):
            bpConflict(g,v,member)
        for member in keys(defs):
            bpConflict(g,v,member)
        bpSpan(bounds,v,neg)
    for i in range(jLen(live)):
        if not bpWork(i):
            return 0
        for j in range(i):
            bpConflict(g,jKey(live,i),jKey(live,j))
    return 1

def bpLiveBlock(w,fn,b):
    bid=jGet(b,"id")
    r=jGet(jGet(w,"blocks"),bid)
    jPut(jGet(w,"liveness"),bid,{"in":bpKeys(jGet(r,"entry")),"out":bpKeys(jGet(r,"exit"))})
    live=jCopy(jGet(r,"exit"))
    end=jLen(jGet(b,"operations"))
    idx=end+1
    bounds={}
    while idx:
        idx=idx-1
        if not bpReversePoint(w,r,bpPoint(b,idx),idx,idx==end,live,bounds):
            return 0
    if not bpEntryConflict(w,fn,b,live,bounds):
        return 0
    for v in keys(bounds):
        span=jGet(bounds,v)
        jPush(jGet(jGet(w,"ranges"),v),[bid,jGet(span,"lo"),jGet(span,"hi")])
    return 1

def bpLive(oir,fn):
    w={"values":{},"active":{},"parameters":{},"graph":{},"ranges":{},"calls":{},"liveness":{},"blocks":{}}
    bpValueIndex(fn,w)
    bpBlockIndex(fn,w)
    bpPropagate(w,fn)
    for b in values(jGet(fn,"blocks")):
        if rd(FAULT):
            return 0
        bpLiveBlock(w,fn,b)
    return w
'''
