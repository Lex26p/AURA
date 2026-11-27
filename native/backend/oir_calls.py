"""Normal-return and error summaries over reachable feasible edges and direct calls."""
CALLS = '''
def boQualified(id):
    return jStrCat(jStrCat(jStrCat(jStrCat(jAt(id,0),"/"),jAt(id,1)),"/"),jAt(id,2))

def boLocal(sf):
    entry=jGet(sf,"entry")
    blocks=jGet(sf,"blocks")
    calls=[]
    errors=[]
    uncertain=0
    feasible={}
    work=[entry]
    pos=0
    while pos<jLen(work):
        bid=jAt(work,pos)
        b=boById(blocks,bid)
        for n in values(boPoints(b)):
            if jGet(n,"memory")!=NIL:
                for e in values(jGet(n,"errors")):
                    boAdd(errors,e)
                op=jGet(n,"op")
                if jLen(jGet(n,"halts")) or jPrefix(op,"port."):
                    uncertain=1
                if jEqual(op,"call"):
                    boAdd(calls,boQualified(jGet(n,"callee")))
        succ=[]
        for e in values(jGet(jGet(jGet(b,"terminator"),"memory"),"edges")):
            dest=jGet(e,"target")
            if boHas(jGet(jGet(jGet(sf,"flow"),"successors"),bid),dest):
                boAdd(work,dest)
                boAdd(succ,dest)
        jPut(feasible,bid,succ)
        pos=pos+1
    if jLen(boDFS(entry,feasible)):
        uncertain=1
    return {"stop":jBool(uncertain),"errors":errors,"calls":calls}

def boSummaries(sir):
    locals={}
    done={}
    for sf in values(jGet(sir,"functions")):
        jPut(locals,boQualified(jGet(sf,"id")),boLocal(sf))
    while jLen(locals)!=jLen(done):
        start=jLen(done)
        for id in keys(locals):
            if jGet(done,id):
                continue
            item=jGet(locals,id)
            ready=1
            uncertain=jNum(jGet(item,"stop"))
            for callee in values(jGet(item,"calls")):
                boundary=jGet(done,callee)
                if not boundary:
                    ready=0
                    break
                if jNum(jGet(boundary,"mayNotReturn")):
                    uncertain=1
                for e in values(jGet(boundary,"errors")):
                    boAdd(jGet(item,"errors"),e)
            if ready:
                jPut(done,id,{"mayNotReturn":jBool(uncertain),"errors":jOrder(jGet(item,"errors"))})
        if jLen(done)==start:
            return boStop(InvalidOIR)
    return done
'''
