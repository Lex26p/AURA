"""Core0 operational graph, edge payloads, and SSA def-use construction."""
GRAPH = '''
def boStop(code):
    if not rd(FAULT):
        wr(FAULT,code)
    return 0

def boSpend(n):
    if n>rd(BO_LEFT):
        return boStop(ResourceLimit)
    wr(BO_LEFT,rd(BO_LEFT)-n)
    return 1

def boHas(arr,v):
    for a in values(arr):
        if jEqual(a,v):
            return 1
    return 0

def boAdd(arr,v):
    if not boHas(arr,v):
        jPush(arr,v)
    return arr

def boList(obj,k):
    arr=jGet(obj,k)
    if not arr:
        arr=[]
        jPut(obj,k,arr)
    return arr

def boPick(src,names):
    obj={}
    for k in values(names):
        v=jGet(src,k)
        if v:
            jPut(obj,k,v)
    return obj

def boById(arr,name):
    for obj in values(arr):
        if jEqual(jGet(obj,"id"),name):
            return obj
    return 0

def boNames(obj):
    names=[]
    for k in keys(obj):
        jPush(names,k)
    return jOrder(names)

def boPoints(block):
    out=jCopy(jGet(block,"operations"))
    return jPush(out,jGet(block,"terminator"))

def boBlockID(ref):
    return jStrCat(jStrCat(jStrCat("arg:",jGet(ref,"block")),":"),jGet(ref,"param"))

def boValue(ref):
    if jGet(ref,"node"):
        return jStrCat("v:",jGet(ref,"node"))
    if jGet(ref,"block"):
        return boBlockID(ref)
    if jGet(ref,"param"):
        return jStrCat("p:",jGet(ref,"param"))
    k=jKey(ref,0)
    v=jGet(ref,k)
    if jKind(v)==BOOL:
        s="true" if jNum(v) else "false"
    else:
        s=jNumStr(jNum(v))
    return jStrCat(jStrCat(jStrCat("lit:",k),":"),s)

def boDefine(ctx,id,t,defn):
    table=jGet(ctx,"defs")
    old=jGet(table,id)
    if not boSpend(1):
        return 0
    if old:
        if not jEqual(jGet(old,"type"),t) or not jEqual(jGet(old,"definition"),defn):
            return boStop(InvalidSSA)
    else:
        jPut(table,id,{"id":id,"type":t,"definition":defn,"uses":[]})
    return id

def boUse(ctx,id,kind,site,n):
    if not boSpend(1):
        return 0
    return jPush(boList(jGet(ctx,"uses"),id),[jUint(kind),site,jUint(n)])

def boNode(ctx,s):
    op=jGet(s,"op")
    name=jGet(s,"id")
    oid=jStrCat("op:",name)
    n=boPick(s,["args","version","type","callee","effects","errors","halts","memory","regionMap"])
    origin=jCopy(jGet(s,"origin"))
    jPut(origin,"root",jGet(ctx,"root"))
    jPut(origin,"sirNode",name)
    jPut(n,"origin",origin)
    jPut(n,"id",oid)
    jPut(n,"opcode",op)
    result=NIL
    t=jGet(s,"type")
    if t!=NIL:
        result=boDefine(ctx,jStrCat("v:",name),t,{"kind":"operation","node":oid})
    jPut(n,"result",result)
    operands=[]
    data=[]
    for src in values(jGet(s,"operands")):
        ref=jGet(src,"value")
        typ=jGet(src,"type")
        id=boValue(ref)
        if jPrefix(id,"lit:") and not jGet(jGet(ctx,"defs"),id):
            boDefine(ctx,id,typ,{"kind":"literal","literal":ref})
        boUse(ctx,id,0,oid,jLen(data))
        jPush(data,id)
        jPush(operands,{"value":id,"type":typ})
    jPut(n,"operands",operands)
    jPut(n,"dependencies",{"data":data})
    if jEqual(op,"call"):
        jPut(n,"callBoundary",jGet(jGet(ctx,"calls"),boQualified(jGet(s,"callee"))))
    return n

def boTargets(n):
    op=jGet(n,"opcode")
    args=jGet(n,"args")
    if jEqual(op,"br"):
        return [["jump",jAt(args,0)]]
    if jEqual(op,"condbr"):
        return [["true",jAt(args,1)],["false",jAt(args,2)]]
    if jEqual(op,"matchResult") or jEqual(op,"enum.match"):
        arms=[]
        for case in values(jAt(args,1)):
            jPush(arms,[jGet(case,"tag"),jGet(case,"edge")])
        return arms
    if jEqual(op,"result.propagate"):
        return [["Ok",jAt(args,1)]]
    if jEqual(op,"array.read") or jEqual(op,"array.write"):
        return [["Ok",jAt(args,jLen(args)-2)],["Bounds",jAt(args,jLen(args)-1)]]
    return []

def boPayload(term,arm):
    if not jEqual(arm,"Ok"):
        return 0
    op=jGet(term,"opcode")
    t=jGet(jAt(jGet(term,"operands"),0),"type")
    if jEqual(op,"matchResult") or jEqual(op,"result.propagate"):
        return boPayloadType(jGet(t,"result"))
    if jEqual(op,"array.read"):
        child=jGet(t,"place")
        if not child:
            child=jGet(t,"to")
        return jGet(child if child else t,"element")
    return 0

def boEdge(ctx,bid,term,arm,target):
    if not boSpend(1):
        return 0
    dest=jGet(target,"target")
    name=jGet(jGet(term,"origin"),"node")
    id=jStrCat(jStrCat(jStrCat("edge:",name),":"),arm)
    args=[]
    t=boPayload(term,arm)
    if t:
        jPush(args,boDefine(ctx,jStrCat("payload:",id),t,{"kind":"payload","edge":id,"node":jGet(term,"id")}))
    for ref in values(jGet(target,"args")):
        jPush(args,boValue(ref))
    for i in range(jLen(args)):
        boUse(ctx,jAt(args,i),1,id,i)
    back=boHas(jGet(ctx,"back"),[bid,dest])
    if back:
        jPush(jGet(ctx,"backedges"),id)
    jPush(boList(jGet(ctx,"in"),dest),id)
    if boHas(jGet(ctx,"reachable"),bid):
        jPush(boList(jGet(ctx,"active"),dest),id)
    jPush(jGet(ctx,"edges"),{"id":id,"from":bid,"to":dest,"arm":arm,"arguments":args,"backedge":jBool(back)})
    return id

def boDFS(entry,succ):
    seen={}
    active={}
    back=[]
    post=[]
    wr(BO_POST,post)
    stack=[]
    jPut(seen,entry,NIL)
    jPut(active,entry,NIL)
    jPush(stack,[entry,jUint(0)])
    depth=1
    while depth:
        if not boSpend(1):
            return back
        row=jAt(stack,depth-1)
        parent=jAt(row,0)
        i=jNum(jAt(row,1))
        children=jGet(succ,parent)
        if i>=jLen(children):
            jDel(active,parent)
            jPush(post,parent)
            depth=depth-1
        else:
            child=jAt(children,i)
            wr(jNth(row,1)+1,jUint(i+1))
            if jGet(active,child):
                jPush(back,[parent,child])
            elif not jGet(seen,child):
                jPut(active,child,NIL)
                jPut(seen,child,NIL)
                nextrow=[child,jUint(0)]
                if depth==jLen(stack):
                    jPush(stack,nextrow)
                else:
                    wr(jNth(stack,depth)+1,nextrow)
                depth=depth+1
    return back

def boBlock(ctx,sb):
    bid=jGet(sb,"id")
    params=[]
    for p in values(jGet(sb,"parameters")):
        name=jGet(p,"id")
        id=boBlockID({"block":bid,"param":name})
        jPush(params,boDefine(ctx,id,jGet(p,"type"),{"kind":"block","block":bid,"name":name}))
    ops=[]
    for n in values(jGet(sb,"operations")):
        jPush(ops,boNode(ctx,n))
    term=boNode(ctx,jGet(sb,"terminator"))
    outgoing=[]
    for pair in values(boTargets(term)):
        jPush(outgoing,boEdge(ctx,bid,term,jAt(pair,0),jAt(pair,1)))
    return {"id":bid,"parameters":params,"incoming":boList(jGet(ctx,"in"),bid),"outgoing":outgoing,"operations":ops,"terminator":term}

def boUseSites(ctx,id):
    uses=[]
    rows=jGet(jGet(ctx,"uses"),id)
    if rows:
        for row in values(jOrder(rows)):
            k=jNum(jAt(row,0))
            site=jAt(row,1)
            i=jAt(row,2)
            rec={"edge":site,"argument":i} if k else {"node":site,"operand":i}
            jPush(uses,rec)
    return uses

def boGraph(sf,root,calls):
    f=boPick(sf,["id","entry","signature","effects","stack","memory"])
    cfg=jCopy(jGet(sf,"flow"))
    ctx={"defs":{},"uses":{},"in":{},"active":{},"root":root,"calls":calls,"edges":[],"backedges":[],"reachable":jGet(cfg,"reachable")}
    jPut(ctx,"back",boDFS(jGet(sf,"entry"),jGet(cfg,"successors")))
    for p in values(jGet(jGet(sf,"signature"),"parameters")):
        id=jGet(p,"id")
        boDefine(ctx,jStrCat("p:",id),jGet(p,"type"),{"kind":"parameter","name":id})
    blocks=[]
    for sb in values(jGet(sf,"blocks")):
        jPush(blocks,boBlock(ctx,sb))
        if rd(FAULT):
            return 0
    for b in values(blocks):
        jOrder(jGet(b,"incoming"))
        bid=jGet(b,"id")
        ins=jOrder(boList(jGet(ctx,"active"),bid))
        for n in values(boPoints(b)):
            jPut(jGet(n,"dependencies"),"control",{"block":bid,"incoming":ins})
    vals=[]
    table=jGet(ctx,"defs")
    for id in values(boNames(table)):
        value=jGet(table,id)
        jPut(value,"uses",boUseSites(ctx,id))
        jPush(vals,value)
    jPut(cfg,"backedges",jOrder(jGet(ctx,"backedges")))
    jPut(f,"cfg",cfg)
    jPut(f,"values",vals)
    jPut(f,"blocks",blocks)
    jPut(f,"edges",jGet(ctx,"edges"))
    return f
'''
