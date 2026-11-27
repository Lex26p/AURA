"""Reconstruct the operational CFG and immediate dominators from actual edge occurrences."""
FLOW = '''
def boAdjacency(fn,succ,pred):
    for block in values(jGet(fn,"blocks")):
        bid=jGet(block,"id")
        if jGet(succ,bid):
            return boStop(InvalidOIR)
        jPut(succ,bid,[])
        jPut(pred,bid,[])
    for edge in values(jGet(fn,"edges")):
        a=jGet(edge,"from")
        b=jGet(edge,"to")
        if not jGet(succ,a) or not jGet(pred,b):
            return boStop(InvalidOIR)
        boAdd(jGet(succ,a),b)
        boAdd(jGet(pred,b),a)
    for block in keys(succ):
        jOrder(jGet(succ,block))
        jOrder(jGet(pred,block))
    return 0

def boIntersection(a,b,parents,rank):
    while not jEqual(a,b):
        if not boSpend(1):
            return 0
        if jNum(jGet(rank,a))>jNum(jGet(rank,b)):
            a=jGet(parents,a)
        else:
            b=jGet(parents,b)
    return a

def boImmediate(pred,b,parents,rank):
    result=0
    for p in values(jGet(pred,b)):
        if jGet(parents,p):
            if result:
                result=boIntersection(result,p,parents,rank)
            else:
                result=p
    return result

def boDominators(rpo,pred):
    entry=jAt(rpo,0)
    parents={}
    rank={}
    jPut(parents,entry,entry)
    for i in range(jLen(rpo)):
        jPut(rank,jAt(rpo,i),jUint(i))
    changed=1
    while changed:
        changed=0
        for b in values(rpo):
            if jEqual(b,entry):
                continue
            if not boSpend(1):
                return 0
            d=boImmediate(pred,b,parents,rank)
            if not d or rd(FAULT):
                return boStop(InvalidOIR)
            if not jEqual(jGet(parents,b),d):
                jPut(parents,b,d)
                changed=1
    jPut(parents,entry,NIL)
    return parents

def boFlow(fn):
    succ={}
    pred={}
    boAdjacency(fn,succ,pred)
    entry=jGet(fn,"entry")
    if rd(FAULT) or not jGet(succ,entry):
        return boStop(InvalidOIR)
    pairs=boDFS(entry,succ)
    post=rd(BO_POST)
    rpo=[]
    for i in range(jLen(post)):
        jPush(rpo,jAt(post,jLen(post)-1-i))
    parents=boDominators(rpo,pred)
    inactive=[]
    backs=[]
    for b in keys(succ):
        if not jGet(parents,b):
            jPush(inactive,b)
    for edge in values(jGet(fn,"edges")):
        back=boHas(pairs,[jGet(edge,"from"),jGet(edge,"to")])
        if not jEqual(jGet(edge,"backedge"),jBool(back)):
            return boStop(InvalidOIR)
        if back:
            jPush(backs,jGet(edge,"id"))
    return {"entry":entry,"predecessors":pred,"successors":succ,"reversePostorder":rpo,"immediateDominator":parents,"reachable":boNames(parents),"unreachable":jOrder(inactive),"backedges":jOrder(backs)}
'''
