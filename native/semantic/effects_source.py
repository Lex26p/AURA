"""Callee-first effect and stack-path closure in canonical Core0."""
EFFECTS = '''
def mEffectLimit(node,upper,actual):
    first=0
    missing=[]
    for item in values(actual):
        if not mHas(upper,item):
            jPush(missing,item)
            kind=jGet(item,"kind")
            if not first or jCmp(kind,first)==1:
                first=kind
    if first:
        wr(EFFECT_BOUND_BLOCK,jGet(cell(NODE_BLOCK,node),"id"))
        return mReject(MissingRead if jEqual(first,"Read") else EffectMismatch,"reachable effects must fit declared contract (including substituted callees)",jSort(upper),jSort(missing))
    return 0

def mBoundary(node,callee,judgement,f):
    out=[]
    sig=cell(SIG,callee)
    maps=jGet(judgement,"regionMap")
    for effect in values(jGet(sig,"effects")):
        kind=jGet(effect,"kind")
        formal=jGet(effect,"region")
        if not formal:
            mAdd(out,effect)
        elif not mHas(jGet(f,"privateFormals"),formal):
            region=jGet(maps,formal)
            if not region:
                for mapping in values(jAt(jGet(node,"args"),1)):
                    if jEqual(jGet(mapping,"formal"),formal):
                        region=jGet(mapping,"actual")
                        break
            if not region:
                return mFail(TypeMismatch)
            if not jPrefix(region,"@"):
                mAdd(out,{"kind":kind,"region":region})
    return out

def mEffectPoint(summary,node):
    wr(NODE,node)
    judgement=cell(JUDG,node)
    f=cell(RAW_POINT,node)
    local=jGet(f,"effects")
    nested=[]
    stopped=[]
    if jEqual(jGet(node,"op"),"port.emit034"):
        jPush(stopped,jUint(74))
    callee=cell(CALLEE,node)
    if callee:
        nested=mBoundary(node,callee,judgement,f)
        other=cell(RAW_SUMMARY,callee)
        mJoin(stopped,jGet(other,"halts"))
        if f:
            if jLen(stopped) and jLen(jGet(f,"activeLocalLoans")) and mHas(jGet(cell(SIG,rd(FUN)),"ensures"),"releaseLocalLoans"):
                return mFail(EffectMismatch)
            mAdd(jGet(summary,"callees"),cell(ID,callee))
            mJoin(jGet(summary,"errors"),jGet(other,"errors"))
            if cell(PATH,callee)>rd(DISPATCH):
                wr(DISPATCH,cell(PATH,callee))
    label=[]
    mJoin(label,local)
    mJoin(label,nested)
    save(LABEL,node,jSort(label))
    save(HALTS,node,jSort(stopped))
    if f:
        mJoin(jGet(summary,"direct"),local)
        mJoin(jGet(summary,"transitive"),nested)
        mJoin(jGet(summary,"errors"),jGet(judgement,"errors"))
        mJoin(jGet(summary,"halts"),stopped)
        upper=jGet(cell(SIG,rd(FUN)),"effects")
        return mEffectLimit(node,upper,label)
    return 0

def mFunctionEffects(d):
    wr(FUN,d)
    wr(NODE,d)
    wr(DISPATCH,0)
    summary={"direct":[],"transitive":[],"errors":[],"halts":[],"callees":[]}
    for block in values(jGet(jGet(d,"body"),"blocks")):
        for node in values(jGet(block,"operations")):
            mEffectPoint(summary,node)
            if rd(FAULT):
                return 0
        mEffectPoint(summary,jGet(block,"terminator"))
        if rd(FAULT):
            return 0
    total=[]
    mJoin(total,jGet(summary,"direct"))
    mJoin(total,jGet(summary,"transitive"))
    regions=[]
    for effect in values(total):
        if jGet(effect,"region"):
            jPush(regions,effect)
    jPut(summary,"total",total)
    jPut(summary,"regions",regions)
    save(RAW_SUMMARY,d,summary)
    public={}
    for name in keys(summary):
        jPut(public,name,jSort(jGet(summary,name)))
    save(EFF,d,public)
    path=cell(LOCAL,d)+rd(DISPATCH)
    if path>STACK_LIMIT:
        wr(NODE,d)
        return mFail(LayoutLimit)
    save(PATH,d,path)
    return 0

def effectsAnalyze():
    for d in values(rd(READY)):
        mFunctionEffects(d)
        if rd(FAULT):
            return rd(FAULT)
    return rd(FAULT)
'''
