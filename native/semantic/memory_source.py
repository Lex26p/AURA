"""Canonical Core0 ownership, loan and initialisation transfer functions.

Each queued state describes one feasible path. Program-point certificates keep
disjuncts and their provenance; repeated (block,state) pairs reach a fixed point.
"""
from . import abi
from . import type_abi
from .memory_codegen import functions

FUN, NODE, REQUIRED, STATES, BLOCKS, QSIZE, QCUR, DISPATCH, FUN_STATUS, READY, EDGES, CURRENT, EFFECT_BOUND_BLOCK = range(1_000_000,1_000_013)
QUEUE_BLOCK, QUEUE_STATE, QUEUE_TOKEN = 1_001_000,1_009_192,1_017_384
RAW_POINT, DECL_WIDTH, DONE, INDIRECT = 1_025_576,1_033_768,1_093_768,1_101_960
RAW_REQUIRED, RAW_SUMMARY = 1_110_152,1_118_344
WIDTH_STACK = 1_130_000
NULL = 1


def definitions():
    import json
    from pathlib import Path
    from .effects_source import EFFECTS
    from .memory_indices import INDICES
    from .common import key
    codes = {name:code for name,code in abi.ERROR.items()}
    values = {**vars(abi),**vars(type_abi),**globals(),**codes}
    profile = Path(__file__).resolve().parents[2] / "platform/linux-x64.json"
    values["STACK_LIMIT"] = json.loads(profile.read_bytes())["limits"]["maxStackPathBytes"]
    values["LAST_WIDTH"] = key(str((1 << 4096) - 1))
    return functions(PRIMITIVES + TRANSFERS + WORKLIST + EFFECTS + INDICES,values)


PRIMITIVES = '''
def mFail(code):
    if not rd(FAULT):
        wr(FAULT,code)
        wr(BLAME,rd(NODE))
    return 0

def mSpend():
    if not rd(BUDGET):
        return mFail(ResourceLimit)
    wr(BUDGET,rd(BUDGET)-1)
    return 1

def mHas(arr,value):
    for other in values(arr):
        if jEqual(other,value):
            return 1
    return 0

def mAdd(arr,value):
    if not mHas(arr,value):
        jPush(arr,value)
    return arr

def mJoin(arr,other):
    for element in values(other):
        mAdd(arr,element)
    return arr

def mTail(arr):
    if jLen(arr):
        return jAt(arr,jLen(arr)-1)
    return 0

def mCat3(a,b,c):
    return jStrCat(jStrCat(a,b),c)

def mFind(arr,id):
    for row in values(arr):
        if jEqual(jGet(row,"id"),id):
            return row
    return 0

def mKey(value):
    name = jGet(value,"param")
    if name:
        block = jGet(value,"block")
        if block:
            return mCat3(jStrCat("block:",block),"/",name)
        return jStrCat("param:",name)
    node = jGet(value,"node")
    if node:
        return jStrCat("node:",node)
    return 0

def mType(value):
    j = cell(JUDG,rd(NODE))
    for pair in values(jGet(j,"operands")):
        if jEqual(jGet(pair,"value"),value):
            return jGet(pair,"type")
    return mFail(InvalidSIR)

def mReferent(typ):
    if jGet(typ,"place"):
        return jGet(typ,"place")
    if jGet(typ,"ref"):
        return jGet(typ,"to")
    return typ

def mNominal(typ):
    addr = jGet(typ,"nominal")
    for d in values(rd(DECLS)):
        key = cell(ID,d)
        if jEqual(jAt(key,0),jGet(addr,"project")) and jEqual(jAt(key,1),jGet(addr,"module")) and jEqual(jAt(key,2),jGet(addr,"def")):
            return d
    return mFail(MissingTarget)

def mWidthDependency(t):
    if jGet(t,"nominal"):
        d = mNominal(t)
        for field in values(jGet(d,"fields")):
            child=cell(NORMAL,jGet(field,"type"))
            if not cell(DECL_WIDTH,child):
                return child
    if jGet(t,"array"):
        child=jGet(t,"element")
        if not cell(DECL_WIDTH,child):
            return child
    return 0

def mLeafWidth(t):
    if jGet(t,"nominal"):
        fields = jGet(mNominal(t),"fields")
        if jLen(fields):
            width = "0"
            for field in values(fields):
                width = mDecAdd(width,cell(DECL_WIDTH,cell(NORMAL,jGet(field,"type"))))
                if mDecLess(LAST_WIDTH,width):
                    return mFail(ResourceLimit)
            return width
    n = jNum(jGet(t,"array"))
    if n:
        width = mDecTimes(cell(DECL_WIDTH,jGet(t,"element")),n)
        if mDecLess(LAST_WIDTH,width):
            return mFail(ResourceLimit)
        return width
    return "1"

def mWidth(typ):
    save(WIDTH_STACK,0,typ)
    depth=1
    while depth and not rd(FAULT):
        if not mSpend():
            return mFail(ResourceLimit)
        t=cell(WIDTH_STACK,depth-1)
        if not cell(DECL_WIDTH,t):
            child=mWidthDependency(t)
            if child:
                if depth>=8192:
                    return mFail(ResourceLimit)
                save(WIDTH_STACK,depth,child)
                depth=depth+1
                continue
            save(DECL_WIDTH,t,mLeafWidth(t))
        depth=depth-1
    return cell(DECL_WIDTH,typ)

def mRight(root,lo,hi,region,mode,via,holder):
    return {"root":root,"lo":lo,"hi":hi,"region":region,"mode":mode,"via":via,"holder":holder}

def mViewRight(a):
    if jGet(a,"invalid"):
        return a
    return {"root":jGet(a,"root"),"range":[jGet(a,"lo"),jGet(a,"hi")],"region":jGet(a,"region"),"mode":jGet(a,"mode"),"via":jGet(a,"via"),"holder":jGet(a,"holder")}

def mOwner(name,region,typ):
    return mRight(name,"0",mWidth(typ),region,"owner",[],NULL)

def mAddress(s,v,t):
    name = mKey(v)
    a = jGet(jGet(s,"rights"),name)
    if a:
        err = jGet(a,"invalid")
        if err:
            if jEqual(err,"UseAfterMove"):
                return mReject(UseAfterMove,"value or borrowed access is no longer live","live right",err)
            return mReject(DeadLoan,"value or borrowed access is no longer live","live right",err)
        return a
    if not name or jGet(t,"ref") or jGet(t,"place"):
        return mReject(DeadLoan,"operand must carry established storage provenance","live place or Ref",v)
    n = jGet(v,"node")
    return mOwner(name,jStrCat("@",n if n else name),t)

def mOverlap(a,b):
    if jEqual(jGet(a,"root"),jGet(b,"root")):
        return mDecLess(jGet(a,"lo"),jGet(b,"hi")) and mDecLess(jGet(b,"lo"),jGet(a,"hi"))
    r = jGet(a,"region")
    return not jPrefix(r,"@") and jEqual(r,jGet(b,"region")) and (jPrefix(jGet(a,"root"),"indirect:") or jPrefix(jGet(b,"root"),"indirect:"))

def mRangeHit(s,kind,a):
    for pair in values(jGet(jGet(s,kind),jGet(a,"root"))):
        if mDecLess(jAt(pair,0),jGet(a,"hi")) and mDecLess(jGet(a,"lo"),jAt(pair,1)):
            return 1
    return 0

def mRangeUnion(old,lo,hi):
    out = []
    pending = 1
    for pair in values(old):
        l = jAt(pair,0)
        h = jAt(pair,1)
        if mDecLess(h,lo):
            jPush(out,pair)
        elif mDecLess(hi,l):
            if pending:
                jPush(out,[lo,hi])
                pending=0
            jPush(out,pair)
        else:
            if mDecLess(l,lo):
                lo=l
            if mDecLess(hi,h):
                hi=h
    if pending:
        jPush(out,[lo,hi])
    return out

def mRangeMinus(old,lo,hi):
    out=[]
    for pair in values(old):
        l=jAt(pair,0)
        h=jAt(pair,1)
        if not mDecLess(lo,h) or not mDecLess(l,hi):
            jPush(out,pair)
        else:
            if mDecLess(l,lo):
                jPush(out,[l,lo])
            if mDecLess(hi,h):
                jPush(out,[hi,h])
    return out

def mRangeSet(s,kind,a,enable):
    table = jGet(s,kind)
    root = jGet(a,"root")
    old = jGet(table,root)
    lo = jGet(a,"lo")
    hi = jGet(a,"hi")
    out = mRangeUnion(old,lo,hi) if enable else mRangeMinus(old,lo,hi)
    if jLen(out):
        jPut(table,root,out)
    else:
        jDel(table,root)
    return 0

def mInitialized(s,a):
    if mRangeHit(s,"initializationFromEntry",a):
        for p in values(jGet(cell(SIG,rd(FUN)),"parameters")):
            if jEqual(jStrCat("param:",jGet(p,"id")),jGet(a,"root")):
                mAdd(rd(REQUIRED),jGet(p,"id"))
    if mRangeHit(s,"moved",a):
        return mReject(UseAfterMove,"value or component was moved on an incoming path","initialized live value",mViewRight(a))
    if mRangeHit(s,"uninitialized",a):
        return mReject(Uninitialized,"every component being read must be initialized on every incoming path","initialized range",mViewRight(a))
    return 0

def mAccess(s,a,write):
    mode=jGet(a,"mode")
    if write and (jEqual(mode,"read") or jEqual(mode,"static")):
        return mReject(IllegalWrite,"the access path must grant exclusive write permission","owner or write Ref",mViewRight(a))
    for loan in values(jGet(s,"loans")):
        other=jGet(loan,"right")
        if not mHas(jGet(a,"via"),jGet(loan,"id")) and mOverlap(a,other) and (write or jEqual(jGet(other,"mode"),"write")):
            return mReject(LoanConflict,"overlapping access conflicts with a live loan",mViewRight(a),jGet(loan,"id"))
    return 0

def mValue(s,v,t):
    if mKey(v):
        a=mAddress(s,v,t)
        if not jGet(t,"ref") and not jGet(t,"place"):
            mInitialized(s,a)
            mAccess(s,a,0)
    return 0

def mMatchRight(a,target,which):
    if jGet(a,"invalid"):
        return 0
    if which==1:
        return jEqual(jGet(a,"root"),target)
    if which==2:
        return mHas(jGet(a,"via"),target)
    if which==3:
        return jEqual(jGet(a,"root"),jGet(target,"root")) and jEqual(jGet(a,"via"),jGet(target,"via"))
    return jEqual(jGet(a,"holder"),target)

def mKill(s,target,which,reason):
    invalid={"invalid":reason}
    rights=jGet(s,"rights")
    for k in keys(rights):
        if mMatchRight(jGet(rights,k),target,which):
            jPut(rights,k,invalid)
    slots=jGet(s,"storedRefs")
    out=[]
    for row in values(slots):
        if mMatchRight(jGet(row,"right"),target,which):
            row=jCopy(row)
            jPut(row,"right",invalid)
        jPush(out,row)
    jPut(s,"storedRefs",out)
    return 0

def mFresh(s,a,uninit):
    for loan in values(jGet(s,"loans")):
        if mOverlap(a,jGet(loan,"right")):
            return mReject(LoanConflict,"previous instance still has an outstanding loan",jGet(a,"root"),jGet(loan,"id"))
    root=jGet(a,"root")
    mKill(s,root,1,"DeadLoan")
    slots=[]
    for row in values(jGet(s,"storedRefs")):
        if not jEqual(jGet(row,"root"),root):
            jPush(slots,row)
    jPut(s,"storedRefs",slots)
    jDel(jGet(s,"moved"),root)
    jDel(jGet(s,"uninitialized"),root)
    jDel(jGet(s,"reachingWrites"),root)
    if uninit:
        mRangeSet(s,"uninitialized",a,1)
    return 0

def mAddWrite(s,root):
    table=jGet(s,"reachingWrites")
    old=jGet(table,root)
    out=jCopy(old) if old else []
    mAdd(out,jGet(rd(NODE),"id"))
    jPut(table,root,out)
    return 0

def mWrite(s,a,definite):
    if definite:
        mRangeSet(s,"moved",a,0)
        mRangeSet(s,"uninitialized",a,0)
        mRangeSet(s,"initializationFromEntry",a,0)
    return mAddWrite(s,jGet(a,"root"))

def mEffect(s,a,f,kind,direct):
    region=jGet(a,"region")
    foreign=not jPrefix(region,"@")
    if foreign and direct:
        mAdd(jGet(f,"effects"),{"kind":kind,"region":region})
    if jEqual(kind,"Read"):
        deps=[]
        table=jGet(s,"reachingWrites")
        mJoin(deps,jGet(table,jGet(a,"root")))
        if foreign:
            mJoin(deps,jGet(table,jStrCat("region:",region)))
        mAdd(jGet(f,"reads"),{"source":jGet(rd(NODE),"id"),"place":mViewRight(a),"reachingWrites":jOrder(deps),"perExecution":jBool(1)})
    elif foreign:
        mAddWrite(s,jStrCat("region:",region))
    return 0

def mDescendant(s,id):
    for loan in values(jGet(s,"loans")):
        via=jGet(jGet(loan,"right"),"via")
        if not jEqual(mTail(via),id) and mHas(via,id):
            return 1
    return 0

def mEnd(s,a):
    id=mTail(jGet(a,"via"))
    loans=jGet(s,"loans")
    if not id or not mFind(loans,id):
        return mReject(DeadLoan,"borrow.end needs an active loan","live loan",mViewRight(a))
    if mDescendant(s,id):
        return mReject(LoanConflict,"a parent loan must outlive its child","no live child",id)
    out=[]
    for row in values(loans):
        if not jEqual(jGet(row,"id"),id):
            jPush(out,row)
    jPut(s,"loans",out)
    mKill(s,id,2,"DeadLoan")
    return 0

def mClose(s):
    closed=[]
    loans=jGet(s,"loans")
    pos=jLen(loans)
    while pos:
        pos=pos-1
        row=jAt(loans,pos)
        id=jGet(row,"id")
        if not jPrefix(id,"input:"):
            mEnd(s,jGet(row,"right"))
            jPush(closed,id)
    return closed

def mActive(s):
    out=[]
    for row in values(jGet(s,"loans")):
        if not jPrefix(jGet(row,"id"),"input:"):
            jPush(out,jGet(row,"id"))
    return out

def mSlot(s,a,new):
    slots=jGet(s,"storedRefs")
    root=jGet(a,"root")
    offset=jGet(a,"lo")
    out=[]
    added=0
    if new:
        entry={"root":root,"lo":offset,"right":new}
    for row in values(slots):
        r=jGet(row,"root")
        lo=jGet(row,"lo")
        if jEqual(r,root) and jEqual(lo,offset):
            if not new:
                return jGet(row,"right")
            jPush(out,entry)
            added=1
        else:
            if new and not added and (jCmp(root,r)==1 or (jEqual(root,r) and mDecLess(offset,lo))):
                jPush(out,entry)
                added=1
            jPush(out,row)
    if new:
        if not added:
            jPush(out,entry)
        jPut(s,"storedRefs",out)
    return 0

def mStored(s,a,t):
    h=mSlot(s,a,0)
    if h:
        err=jGet(h,"invalid")
        if err:
            return mFail(UseAfterMove if jEqual(err,"UseAfterMove") else DeadLoan)
        return h
    if jPrefix(jGet(a,"region"),"@"):
        return mFail(DeadLoan)
    root=mCat3(jStrCat("indirect:",jGet(a,"root")),"/",jGet(a,"lo"))
    loan=jStrCat("input:",root)
    right=mRight(root,"0",mWidth(jGet(t,"to")),jGet(t,"region"),jGet(t,"ref"),[loan],root)
    jPush(jGet(s,"loans"),{"id":loan,"right":right})
    mSlot(s,a,right)
    return right

def mTransfer(s,v,a):
    if mDescendant(s,mTail(jGet(a,"via"))):
        return mFail(LoanConflict)
    if jEqual(jGet(a,"mode"),"write"):
        mKill(s,a,3,"UseAfterMove")
    elif v:
        mKill(s,jGet(a,"holder"),4,"UseAfterMove")
    if v:
        jPut(jGet(s,"rights"),mKey(v),{"invalid":"UseAfterMove"})
    return 0
'''


TRANSFERS = '''
def mField(s,args,t):
    a=mAddress(s,jAt(args,0),t)
    typ=mReferent(t)
    offset=jGet(a,"lo")
    for field in values(jGet(mNominal(typ),"fields")):
        width=mWidth(cell(NORMAL,jGet(field,"type")))
        if jEqual(jGet(field,"id"),jAt(args,1)):
            out=jCopy(a)
            jPut(out,"lo",offset)
            jPut(out,"hi",mDecAdd(offset,width))
            return out
        offset=mDecAdd(offset,width)
    return mFail(MissingTarget)

def mBorrow(s,v,t,r,write):
    a=mAddress(s,v,t)
    mAccess(s,a,write)
    if not write:
        mInitialized(s,a)
    id=jGet(rd(NODE),"id")
    loans=jGet(s,"loans")
    if mFind(loans,id):
        return mFail(LoanConflict)
    via=jCopy(jGet(a,"via"))
    jPush(via,id)
    result=jCopy(a)
    jPut(result,"mode",jGet(r,"ref"))
    jPut(result,"via",via)
    jPut(result,"holder",jStrCat("node:",id))
    jPush(loans,{"id":id,"right":result})
    return result

def mCopyMove(s,f,v,t,r,move):
    if not mKey(v):
        return 0
    a=mAddress(s,v,t)
    if jGet(t,"ref"):
        if move:
            mTransfer(s,v,a)
        return a
    if move and not jEqual(jGet(a,"mode"),"owner"):
        return mFail(IllegalWrite)
    mAccess(s,a,move)
    mInitialized(s,a)
    if jGet(t,"place"):
        mEffect(s,a,f,"Read",1)
    result=0
    if jGet(r,"ref"):
        result=mStored(s,a,r)
        if move and jEqual(jGet(result,"mode"),"write"):
            mTransfer(s,0,result)
    if move:
        mRangeSet(s,"moved",a,1)
    return result

def mStoredTransfer(s,a,v,vt):
    if not jPrefix(jGet(a,"region"),"@") or jEqual(jGet(a,"mode"),"static"):
        return mFail(DeadLoan)
    incoming=mAddress(s,v,vt)
    if jEqual(jGet(incoming,"mode"),"write"):
        mTransfer(s,v,incoming)
    else:
        incoming=jCopy(incoming)
        jPut(incoming,"holder",mCat3(jStrCat("slot:",jGet(a,"root")),"/",jGet(a,"lo")))
    mSlot(s,a,incoming)
    return 0

def mReadWrite(s,f,args,t,r,op):
    a=mAddress(s,jAt(args,0),t)
    write=jEqual(op,"ref.store")
    mAccess(s,a,write)
    result=0
    if write:
        v=jAt(args,1)
        vt=mType(v)
        mValue(s,v,vt)
        if jGet(vt,"ref"):
            mStoredTransfer(s,a,v,vt)
        mWrite(s,a,1)
    if jEqual(op,"port.write"):
        mAdd(jGet(f,"effects"),{"kind":"Emit","port":"stdout"})
        if not jNum(jGet(mReferent(t),"array")):
            return 0
    if not write:
        mInitialized(s,a)
        if jGet(r,"ref"):
            result=mStored(s,a,r)
    mEffect(s,a,f,"Write" if write else "Read",1)
    return result

def mCompatible(passed,a):
    for other in values(passed):
        if mOverlap(a,other) and (jEqual(jGet(a,"mode"),"write") or jEqual(jGet(other,"mode"),"write")):
            return mFail(LoanConflict)
    jPush(passed,a)
    return 0

def mOrigin(a,r,pairs,origins,locality):
    actual=jGet(pairs,r)
    origin=jGet(a,"region")
    old=jGet(origins,actual)
    if old and not jEqual(old,origin):
        return mFail(TypeMismatch)
    jPut(origins,actual,origin)
    if not jGet(locality,r) or not jPrefix(origin,"@"):
        jPut(locality,r,jBool(jPrefix(origin,"@")))
    return 0

def mCallUse(s,f,a,r,ft,eff):
    if mHas(eff,{"kind":"Read","region":r}):
        mAccess(s,a,0)
        mEffect(s,a,f,"Read",0)
    if jEqual(jGet(ft,"ref"),"write") and mHas(eff,{"kind":"Write","region":r}):
        mAccess(s,a,1)
        mEffect(s,a,f,"Write",0)
        mWrite(s,a,0)
    return 0

def mCallLevel(s,f,formal,ft,a,callee,seen,origins,locality,pairs):
    while jGet(ft,"ref") and not rd(FAULT):
        r=jGet(ft,"region")
        mOrigin(a,r,pairs,origins,locality)
        if mHas(cell(RAW_REQUIRED,callee),jGet(formal,"id")):
            mInitialized(s,a)
        mCallUse(s,f,a,r,ft,jGet(cell(SIG,callee),"effects"))
        ft=jGet(ft,"to")
        if jGet(ft,"ref"):
            a=mStored(s,a,ft)
            mAccess(s,a,jEqual(jGet(ft,"ref"),"write"))
            mCompatible(seen,a)
    return 0

def mCall(s,f,args):
    callee=cell(CALLEE,rd(NODE))
    sig=cell(SIG,callee)
    seen=[]
    origins={}
    locality={}
    pairs={}
    for pair in values(jAt(args,1)):
        jPut(pairs,jGet(pair,"formal"),jGet(pair,"actual"))
    pos=0
    for formal in values(jGet(sig,"parameters")):
        v=jAt(jAt(args,2),pos)
        pos=pos+1
        t=mType(v)
        mValue(s,v,t)
        ft=jGet(formal,"type")
        if jGet(ft,"ref"):
            a=mAddress(s,v,t)
            mAccess(s,a,jEqual(jGet(ft,"ref"),"write"))
            mCompatible(seen,a)
            mCallLevel(s,f,formal,ft,a,callee,seen,origins,locality,pairs)
    old=jGet(f,"privateFormals")
    out=[]
    for name in keys(locality):
        if jEqual(jGet(locality,name),jBool(1)) and (not old or mHas(old,name)):
            jPush(out,name)
    jPut(f,"privateFormals",out)
    return 0

def mGeneric(s,node):
    args=jGet(node,"args")
    op=jGet(node,"op")
    if jEqual(op,"br") or jEqual(op,"return.unit"):
        return 0
    if jEqual(op,"condbr") or jEqual(op,"enum.match") or jEqual(op,"matchResult") or jEqual(op,"result.propagate"):
        v=jAt(args,0)
        mValue(s,v,mType(v))
        return 0
    for operand in values(jGet(cell(JUDG,node),"operands")):
        mValue(s,jGet(operand,"value"),jGet(operand,"type"))
    return 0

def mGenericExit(s,f,node):
    op=jGet(node,"op")
    if jEqual(op,"return") or jEqual(op,"return.unit"):
        mAdd(jGet(f,"exits"),{"kind":"return","closed":mClose(s)})
    elif jEqual(op,"result.propagate"):
        mAdd(jGet(f,"exits"),{"kind":"errorReturn","closed":mClose(mClone(s))})
    elif jEqual(op,"port.emit034"):
        mAdd(jGet(f,"effects"),{"kind":"Emit","port":"stdout"})
        active=mActive(s)
        if jLen(active) and mHas(jGet(cell(SIG,rd(FUN)),"ensures"),"releaseLocalLoans"):
            return mFail(ContractMismatch)
        mAdd(jGet(f,"exits"),{"kind":"halt74","outstanding":active})
    return 0

def mSimple(s,f,node,r,name):
    op=jGet(node,"op")
    args=jGet(node,"args")
    v=jAt(args,0)
    if jEqual(op,"stack.place"):
        a=mOwner(name,jStrCat("@",jGet(node,"id")),jGet(r,"place"))
        mFresh(s,a,1)
        return a
    if jEqual(op,"static.place"):
        for d in values(rd(DECLS)):
            id=cell(ID,d)
            if jEqual(jAt(id,1),jGet(v,"module")) and jEqual(jAt(id,2),jGet(v,"def")):
                root=mCat3(mCat3(jStrCat("static:",jAt(id,0)),"/",jAt(id,1)),"/",jAt(id,2))
                return mRight(root,"0",mWidth(jGet(r,"place")),jStrCat("@",root),"static",[],NULL)
        return mFail(MissingTarget)
    if jEqual(op,"call"):
        mJoin(jGet(f,"activeLocalLoans"),mActive(s))
        mCall(s,f,args)
        return 0
    if jEqual(op,"record.field"):
        return mField(s,args,mType(v))
    if jEqual(op,"borrow.read") or jEqual(op,"borrow.write"):
        return mBorrow(s,v,mType(v),r,jEqual(op,"borrow.write"))
    if jEqual(op,"borrow.end"):
        mEnd(s,mAddress(s,v,mType(v)))
        return 0
    if jEqual(op,"move") or jEqual(op,"copy"):
        return mCopyMove(s,f,v,mType(v),r,jEqual(op,"move"))
    if jEqual(op,"ref.load") or jEqual(op,"ref.store") or jEqual(op,"port.write"):
        return mReadWrite(s,f,args,mType(v),r,op)
    if not jEqual(op,"array.write") and not jEqual(op,"array.read"):
        mGeneric(s,node)
        mGenericExit(s,f,node)
    return 0

def mStep(s,f,node):
    id=jGet(node,"id")
    r=jGet(cell(JUDG,node),"type")
    name=jStrCat("node:",id)
    a=mSimple(s,f,node,r,name)
    if rd(FAULT):
        return 0
    if a:
        if jGet(r,"ref"):
            a=jCopy(a)
            jPut(a,"holder",name)
        jPut(jGet(s,"rights"),name,a)
    elif r and r!=NULL:
        mFresh(s,mOwner(name,jStrCat("@",id),r),0)
        jDel(jGet(s,"rights"),name)
    return 0

def mBind(s,edge,block):
    params=jGet(block,"parameters")
    args=jGet(edge,"args")
    implicit=jLen(params)-jLen(args)
    transfers=[]
    passed=[]
    i=0
    for p in values(params):
        t=cell(NORMAL,jGet(p,"type"))
        a=0
        if i>=implicit:
            v=jAt(args,i-implicit)
            vt=mType(v)
            mValue(s,v,vt)
            if jGet(t,"ref"):
                a=mAddress(s,v,vt)
                mCompatible(passed,a)
        jPush(transfers,a if a else NULL)
        i=i+1
    i=0
    for p in values(params):
        name=mCat3(jStrCat("block:",jGet(block,"id")),"/",jGet(p,"id"))
        a=jAt(transfers,i)
        if a==NULL:
            mFresh(s,mOwner(name,jStrCat("@",name),cell(NORMAL,jGet(p,"type"))),0)
            jDel(jGet(s,"rights"),name)
        else:
            if jEqual(jGet(a,"mode"),"read"):
                a=jCopy(a)
                jPut(a,"holder",name)
            jPut(jGet(s,"rights"),name,a)
        i=i+1
    return 0

def mArray(s,f,node):
    args=jGet(node,"args")
    target=jAt(args,0)
    index=jAt(args,1)
    ty=mType(target)
    arr=mReferent(ty)
    n=jNum(jGet(arr,"array"))
    known=jGet(index,"u32")
    idx=jNum(known)
    write=jEqual(jGet(node,"op"),"array.write")
    a=mAddress(s,target,ty)
    mValue(s,index,mType(index))
    if write:
        v=jAt(args,2)
        mValue(s,v,mType(v))
    if n and (not known or idx<n):
        ok=mClone(s)
        if known or n==1:
            w=mWidth(jGet(arr,"element"))
            low=mDecAdd(jGet(a,"lo"),mDecTimes(w,idx))
            a=jCopy(a)
            jPut(a,"lo",low)
            jPut(a,"hi",mDecAdd(low,w))
        mAccess(ok,a,write)
        if write:
            mWrite(ok,a,known or n==1)
        else:
            mInitialized(ok,a)
        mEffect(ok,a,f,"Write" if write else "Read",1)
        mEdge(ok,f,jAt(args,jLen(args)-2))
    if not known or idx>=n:
        mEdge(mClone(s),f,mTail(args))
    return 0

def mBranches(s,f,node):
    op=jGet(node,"op")
    args=jGet(node,"args")
    if jEqual(op,"array.read") or jEqual(op,"array.write"):
        return mArray(s,f,node)
    if jEqual(op,"condbr"):
        mEdge(mClone(s),f,jAt(args,1))
        mEdge(mClone(s),f,jAt(args,2))
    elif jEqual(op,"br"):
        mEdge(mClone(s),f,jAt(args,0))
    elif jEqual(op,"result.propagate"):
        mEdge(mClone(s),f,jAt(args,1))
    elif jEqual(op,"matchResult") or jEqual(op,"enum.match"):
        for case in values(jAt(args,1)):
            mEdge(mClone(s),f,jGet(case,"edge"))
    else:
        token=mPoint(s)
        mAdd(jGet(f,"after"),token)
        mAdd(jGet(rd(CURRENT),"out"),token)
    return 0
'''


WORKLIST = '''
def mBlank():
    return {"rights":{},"storedRefs":[],"loans":[],"moved":{},"uninitialized":{},"initializationFromEntry":{},"reachingWrites":{}}

def mClone(s):
    out={}
    for k in keys(s):
        jPut(out,k,jCopy(jGet(s,k)))
    return out

def mStart(d):
    s=mBlank()
    sig=cell(SIG,d)
    for p in values(jGet(sig,"parameters")):
        t=jGet(p,"type")
        mode=jGet(t,"ref")
        if mode:
            name=jStrCat("param:",jGet(p,"id"))
            loan=jStrCat("input:",name)
            region=jGet(t,"region")
            a=mRight(name,"0",mWidth(jGet(t,"to")),region,mode,[loan],name)
            jPut(jGet(s,"rights"),name,a)
            jPush(jGet(s,"loans"),{"id":loan,"right":a})
            if jEqual(mode,"write"):
                mRangeSet(s,"initializationFromEntry",a,1)
            if jEqual(mode,"read") or jGet(jGet(t,"to"),"ref") or mHas(jGet(sig,"requires"),"initialized") or mHas(jGet(sig,"effects"),{"kind":"Read","region":region}):
                mAdd(rd(REQUIRED),jGet(p,"id"))
    return s

def mView(s):
    rights={}
    old=jGet(s,"rights")
    for k in keys(old):
        jPut(rights,k,mViewRight(jGet(old,k)))
    loans=[]
    for row in values(jGet(s,"loans")):
        jPush(loans,{"id":jGet(row,"id"),"right":mViewRight(jGet(row,"right"))})
    slots=[]
    for row in values(jGet(s,"storedRefs")):
        jPush(slots,{"root":jGet(row,"root"),"offset":jGet(row,"lo"),"right":mViewRight(jGet(row,"right"))})
    writes={}
    versions=jGet(s,"reachingWrites")
    for name in keys(versions):
        jPut(writes,name,jOrder(jCopy(jGet(versions,name))))
    return {"rights":rights,"storedRefs":slots,"loans":loans,"reachingWrites":writes,"moved":jCopy(jGet(s,"moved")),"uninitialized":jCopy(jGet(s,"uninitialized")),"initializationFromEntry":jCopy(jGet(s,"initializationFromEntry"))}

def mPoint(s):
    view=mView(s)
    token=jDigest("memory-state",view)
    table=rd(STATES)
    for existing in keys(table):
        if jEqual(existing,token):
            return existing
    jPut(table,token,view)
    return token

def mEnqueue(block,s,token):
    table=rd(BLOCKS)
    name=jGet(block,"id")
    row=jGet(table,name)
    if not row:
        row={"in":[],"out":[]}
        jPut(table,name,row)
    incoming=jGet(row,"in")
    if mHas(incoming,token):
        return 0
    if rd(QSIZE)>=8192:
        return mFail(ResourceLimit)
    pos=rd(QSIZE)
    jPush(incoming,token)
    save(QUEUE_BLOCK,pos,block)
    save(QUEUE_STATE,pos,s)
    save(QUEUE_TOKEN,pos,token)
    wr(QSIZE,pos+1)
    return 0

def mEdge(s,f,edge):
    block=cell(EDGE_DEST,edge)
    mBind(s,edge,block)
    if rd(FAULT):
        return 0
    token=mPoint(s)
    mAdd(jGet(f,"after"),token)
    mAdd(jGet(rd(CURRENT),"out"),token)
    mAdd(jGet(f,"edges"),{"target":jGet(block,"id"),"state":token})
    return mEnqueue(block,s,token)

def mFacts(node):
    f=cell(RAW_POINT,node)
    if not f:
        f={"before":[],"after":[],"effects":[],"reads":[],"exits":[],"edges":[],"activeLocalLoans":[]}
        save(RAW_POINT,node,f)
    return f

def mRunBlock(pos):
    s=cell(QUEUE_STATE,pos)
    block=cell(QUEUE_BLOCK,pos)
    last=cell(QUEUE_TOKEN,pos)
    wr(CURRENT,jGet(rd(BLOCKS),jGet(block,"id")))
    for node in values(jGet(block,"operations")):
        wr(NODE,node)
        if not mSpend():
            return 0
        f=mFacts(node)
        mAdd(jGet(f,"before"),last)
        mStep(s,f,node)
        if rd(FAULT):
            return 0
        last=mPoint(s)
        mAdd(jGet(f,"after"),last)
    node=jGet(block,"terminator")
    wr(NODE,node)
    f=mFacts(node)
    mAdd(jGet(f,"before"),last)
    mStep(s,f,node)
    if not rd(FAULT):
        mBranches(s,f,node)
    return 0

def mFinishNode(node):
    f=cell(RAW_POINT,node)
    if not f:
        save(POINT,node,NULL)
        return 0
    row={"before":jSort(jGet(f,"before")),"after":jSort(jGet(f,"after")),"effects":jSort(jGet(f,"effects")),"reads":jSort(jGet(f,"reads")),"exits":jSort(jGet(f,"exits"))}
    if jLen(jGet(f,"edges")):
        jPut(row,"edges",jSortEdges(jGet(f,"edges")))
    if jGet(f,"privateFormals"):
        jPut(row,"privateFormals",jSort(jGet(f,"privateFormals")))
        jPut(row,"activeLocalLoans",jSort(jGet(f,"activeLocalLoans")))
    save(POINT,node,row)
    return 0

def mFunction(d):
    wr(FUN,d)
    wr(NODE,d)
    wr(REQUIRED,[])
    wr(STATES,{})
    wr(BLOCKS,{})
    wr(QSIZE,0)
    body=jGet(d,"body")
    blocks=jGet(body,"blocks")
    entry=mFind(blocks,jGet(body,"entry"))
    s=mStart(d)
    mEnqueue(entry,s,mPoint(s))
    i=0
    while i<rd(QSIZE) and not rd(FAULT):
        mRunBlock(i)
        i=i+1
    if rd(FAULT):
        return 0
    for b in values(blocks):
        for node in values(jGet(b,"operations")):
            mFinishNode(node)
        mFinishNode(jGet(b,"terminator"))
    seen=rd(BLOCKS)
    for k in keys(seen):
        old=jGet(seen,k)
        jPut(seen,k,{"in":jSort(jGet(old,"in")),"out":jSort(jGet(old,"out"))})
    save(RAW_REQUIRED,d,rd(REQUIRED))
    save(MEM,d,{"states":rd(STATES),"blocks":seen,"requiredInitializedParameters":jSort(rd(REQUIRED))})
    return 0

def mReady(d):
    for b in values(jGet(jGet(d,"body"),"blocks")):
        for n in values(jGet(b,"operations")):
            callee=cell(CALLEE,n)
            if callee and not cell(DONE,callee):
                return 0
    return 1

def memoryAnalyze():
    order=[]
    wr(READY,order)
    all=rd(FNS)
    while jLen(order)<jLen(all) and not rd(FAULT):
        size=jLen(order)
        for d in values(all):
            if not cell(DONE,d) and mReady(d):
                mFunction(d)
                if rd(FAULT):
                    return rd(FAULT)
                save(DONE,d,1)
                jPush(order,d)
        if size==jLen(order):
            for d in values(all):
                if not cell(DONE,d):
                    wr(NODE,d)
                    mFail(Recursion)
                    return rd(FAULT)
    return rd(FAULT)

def mReject(code,rule,expected,actual):
    if not rd(FAULT):
        wr(FAULT_RULE,rule)
        wr(FAULT_EXPECTED,expected)
        wr(FAULT_ACTUAL,actual)
    return mFail(code)
'''
