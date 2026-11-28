"""Materialize the independently compiled concrete and generic Core0 modules."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "archive/core0-rc1"))
from native.semantic.memory_codegen import functions
from w2.tests import programs as c

# All domain decisions below become Core0 functions. The target, including the
# type table, exhaustiveness check, value ownership and instruction selection,
# runs inside the object produced by the archived Stage 2.
SOURCE = """
def load(base,index):
    return cell(base,index)

def store(base,index,value):
    save(base,index,value)
    return 1

def reject(code):
    wr(8,code)
    return 0

def find(base,count,symbol):
    for i in range(count):
        if load(base,i)==symbol:
            return i+1
    return 0

def checkType(kind,version):
    if kind<4:
        if not kind or kind==3 or version:
            return reject(2)
        return 1
    pos=find(TYPE,rd(0),kind)
    if not pos:
        return reject(2)
    if load(VER,pos-1)!=version:
        return reject(3)
    return 1

def types():
    for i in range(rd(0)):
        symbol=load(TYPE,i)
        if symbol<4 or not load(VER,i) or find(TYPE,i,symbol):
            return reject(4)
    return 1

def variants():
    for i in range(rd(1)):
        owner=load(VOWNER,i)
        pos=find(TYPE,rd(0),owner)
        if not pos:
            return reject(2)
        payload=load(VPAY,i)
        if not payload or payload>3:
            return reject(5)
        variant=load(VNAME,i)
        if not variant:
            return reject(4)
        tag=0
        for j in range(rd(1)):
            if load(VOWNER,j)==owner:
                other=load(VNAME,j)
                if other<variant:
                    tag=tag+1
                if j!=i and other==variant:
                    return reject(4)
        store(VTAG,i,tag)
        store(VCOUNT,pos,load(VCOUNT,pos)+1)
    for i in range(rd(0)):
        if not load(VCOUNT,i+1):
            return reject(6)
    return 1

def variantIndex(owner,name):
    for i in range(rd(1)):
        if load(VOWNER,i)==owner and load(VNAME,i)==name:
            return i+1
    reject(7)
    return 0

def define(slot,fn,kind,version):
    if not slot or slot>160:
        return reject(1)
    if load(LOCAL,slot):
        return reject(4)
    store(LOCAL,slot,kind)
    store(LVER,slot,version)
    store(OWNER,slot,fn)
    return 1

def require(slot,fn,kind,version):
    if not slot or slot>160 or load(OWNER,slot)!=fn:
        return reject(8)
    if load(MOVED,slot):
        return reject(9)
    if load(LOCAL,slot)!=kind:
        return reject(5)
    if load(LVER,slot)!=version:
        return reject(3)
    if kind>3:
        store(MOVED,slot,1)
    return 1

def signatures():
    for i in range(rd(2)):
        name=load(FNAME,i)
        if not name or find(FNAME,i,name):
            return reject(4)
        if not checkType(load(FRESULT,i),load(FRVER,i)):
            return 0
        param=load(FPARAM,i)
        if param:
            version=load(FPVER,i)
            if not checkType(param,version):
                return 0
            if not define(load(FSLOT,i),name,param,version):
                return 0
        elif load(FSLOT,i) or load(FPVER,i):
            return reject(10)
    return 1

def sumType(i):
    kind=load(TARGET,i)
    if kind<4:
        return reject(2)
    return checkType(kind,load(TVER,i))

def literal(kind,value):
    if kind==2:
        return 1
    if kind==1 and value<256:
        return 1
    return reject(5)

def construct(i,fn):
    kind=load(TARGET,i)
    version=load(TVER,i)
    if not sumType(i):
        return 0
    pos=variantIndex(kind,load(B,i))
    if not pos:
        return 0
    payload=load(VPAY,pos-1)
    operand=load(A,i)
    if payload==3:
        if operand:
            return reject(5)
    elif not require(operand,fn,payload,0):
        return 0
    store(TAG,i,load(VTAG,pos-1))
    store(PAY,i,payload)
    store(LOWER,i,12)
    return define(load(DEST,i),fn,kind,version)

def call(i,fn):
    pos=find(FNAME,rd(2),load(TARGET,i))
    if not pos:
        return reject(11)
    j=pos-1
    param=load(FPARAM,j)
    arg=load(A,i)
    if param:
        if not require(arg,fn,param,load(FPVER,j)):
            return 0
    elif arg:
        return reject(10)
    store(TAG,i,pos)
    store(LOWER,i,13)
    return define(load(DEST,i),fn,load(FRESULT,j),load(FRVER,j))

def arm(i,owner,out,mark):
    pos=variantIndex(owner,load(ANAME,i))
    if not pos:
        return 0
    j=pos-1
    if load(SEEN,j)==mark:
        return reject(12)
    store(SEEN,j,mark)
    kind=load(VPAY,j)
    action=load(AYIELD,i)
    val=load(ALIT,i)
    if action==1:
        if kind!=out:
            return reject(5)
    elif action==2:
        if not literal(out,val):
            return 0
    elif action==3:
        if kind!=1 or out!=2:
            return reject(5)
    elif action==4:
        if out!=1 or not literal(kind,val):
            return reject(5)
    else:
        return reject(15)
    store(ATAG,i,load(VTAG,j))
    store(APAY,i,kind)
    store(ACTION,i,action)
    return 1

def matchSum(i,fn):
    kind=load(TARGET,i)
    if not sumType(i):
        return 0
    if not require(load(A,i),fn,kind,load(TVER,i)):
        return 0
    out=load(B,i)
    if out!=1 and out!=2:
        return reject(5)
    count=0
    mark=i+1
    for j in range(rd(4)):
        if load(AOP,j)==mark:
            if not arm(j,kind,out,mark):
                return 0
            count=count+1
    if count!=load(VCOUNT,find(TYPE,rd(0),kind)):
        return reject(13)
    store(LOWER,i,14)
    return define(load(DEST,i),fn,out,0)

def compute(i):
    fn=load(OFN,i)
    if not find(FNAME,rd(2),fn):
        return reject(11)
    op=load(OP,i)
    kind=load(TARGET,i)
    if op==1:
        if not literal(kind,load(LIT,i)):
            return 0
        store(LOWER,i,11)
        return define(load(DEST,i),fn,kind,0)
    if op==2:
        return construct(i,fn)
    if op==3:
        return call(i,fn)
    if op==4:
        return matchSum(i,fn)
    if op==5:
        if not literal(kind,load(LIT,i)):
            return 0
        if not require(load(A,i),fn,kind,0) or not require(load(B,i),fn,kind,0):
            return 0
        store(LOWER,i,15)
        return define(load(DEST,i),fn,kind,0)
    return reject(15)

def compileCore1():
    if rd(0)>16 or rd(1)>64 or rd(2)>32 or rd(3)>128 or rd(4)>128:
        return reject(1)
    if not types() or not variants() or not signatures():
        return 0
    for i in range(rd(3)):
        wr(9,i+1)
        if not compute(i):
            return 0
    wr(9,0)
    for i in range(rd(2)):
        if not require(load(FRET,i),load(FNAME,i),load(FRESULT,i),load(FRVER,i)):
            return 0
    entry=find(FNAME,rd(2),rd(5))
    if not entry:
        return reject(14)
    if load(FPARAM,entry-1) or load(FRESULT,entry-1)!=1:
        return reject(14)
    wr(10,1)
    return 1

def genericWitness():
    chosen=0
    for i in range(rd(6)):
        row=16+i*6
        if not find(3090,rd(7),rd(row+3)):
            continue
        if rd(row+1)!=rd(1) or rd(row+2)!=rd(2):
            continue
        if rd(row+3)!=rd(row+4) and rd(row+3)!=rd(row+5):
            return reject(20)
        if chosen:
            return reject(19)
        chosen=i+1
    if not chosen:
        return reject(18)
    wr(11,chosen)
    return 1

def genericInstance():
    if find(16,rd(6),rd(1)):
        return 1
    if rd(4)>rd(5):
        wr(13,2)
        return reject(1)
    if rd(6)>=rd(3):
        wr(13,1)
        return reject(1)
    wr(12,1)
    return 1

def inferGenericTerms():
    j=0
    for i in range(rd(1)):
        if j>=rd(2):
            return reject(16)
        formal=16+i*4
        actual=1552+j*4
        param=rd(formal+1)
        if param:
            end=rd(actual+2)
            if param>rd(3):
                return reject(15)
            if end<=j or end>rd(2):
                return reject(15)
            previous=rd(3584+param-1)
            if previous:
                if rd(1552+(previous-1)*4+1)!=rd(actual+1):
                    return reject(16)
            else:
                wr(3584+param-1,j+1)
            j=end
        else:
            if rd(formal)!=rd(actual) or rd(formal+3)!=rd(actual+3):
                return reject(16)
            j=j+1
    if j!=rd(2):
        return reject(16)
    for p in range(rd(3)):
        if not rd(3584+p):
            return reject(22)
    return 1

def compileGenerics():
    if rd(6)>512 or rd(7)>1006:
        return reject(1)
    op=rd(0)
    if op>=6:
        if rd(1)>384 or rd(2)>384 or rd(3)>384:
            return reject(1)
    if op==1:
        if rd(1)!=rd(2):
            return reject(16)
    elif op==2:
        if not find(16,rd(6),rd(1)):
            return reject(17)
    elif op==3:
        if not genericWitness():
            return 0
    elif op==4:
        if rd(1)!=rd(2):
            return reject(21)
    elif op==5:
        if not genericInstance():
            return 0
    elif op==6:
        if not inferGenericTerms():
            return 0
    elif op==7:
        for i in range(rd(1)):
            wr(3584+i,find(3100,rd(3),rd(16+i*4)))
    else:
        return reject(15)
    wr(10,1)
    return 1
"""

if __name__ == "__main__":
    from frame_layout import PLANES
    definitions = functions(SOURCE, PLANES)
    for f in definitions:
        f["body"]["contract"]["parameters"][0]["type"]["to"]["array"] = 4096
    run = c.linear("run", [], "U8", [], c.ret({"u8":0}))
    generic = {"genericWitness","genericInstance","inferGenericTerms","compileGenerics"}
    shared = {"load","reject","find"}
    concrete = [f for f in definitions if f["id"] not in generic]
    symbolic = [f for f in definitions if f["id"] in generic | shared]
    for module, filename, parts in (("app","compiler.cj1",concrete), ("generics","generic.cj1",symbolic)):
        package = c.package("auraCore1Compiler",[c.mod(module,[run,*parts])],owner=module)
        (HERE/filename).write_bytes(c.cj1.encode(package))
