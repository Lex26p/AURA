"""Publish RC1 allocation, layout, static images and ABI rules as ordinary Core0 functions."""
import json
from pathlib import Path
from native.semantic import abi
from native.semantic.memory_codegen import functions
from .alloc_live import LIVE
from .alloc_frame import FRAME, VERIFY
from .alloc_static import STATIC
from .alloc_verify import ROLES

ROOT = Path(__file__).resolve().parents[2]
TARGET = json.loads((ROOT / "platform/linux-x64.json").read_bytes())
FORMS = json.loads((ROOT / "catalog/results.json").read_bytes())["forms"]


def keyed(name, values, predicate="jEqual"):
    lines = [f"def {name}(x):"]
    for k,v in values:
        lines.extend([f"    if {predicate}(x,{k!r}):", f"        return {v!r}"])
    lines.append("    return 0")
    return "\n".join(lines)+"\n"


def definitions():
    persistent = (r.lower() for r in TARGET["preserve"] if r not in ("RBP","RSP"))
    catalog = keyed("bpArgReg", enumerate(x.lower() for x in TARGET["args"]),"bpSameIndex")
    catalog += keyed("bpColor", enumerate(persistent),"bpSameIndex")
    catalog += keyed("bpScalarSize", ((k,v["size"]) for k,v in TARGET["scalar"].items()))
    catalog += keyed("bpScalarAlign", ((k,v["align"]) for k,v in TARGET["scalar"].items()))
    catalog += keyed("bpSmallForm", ((f["id"],1) for f in FORMS if f["codec"]=="eax.u8-overflow/1"))
    catalog += keyed("bpPayloadType", ((f["id"],f["payload"]) for f in FORMS))
    catalog += "def bpErrorTag(form,tag):\n"
    for f in FORMS:
        catalog += f"    if jEqual(form,{f['id']!r}):\n"
        for name,n in f["err"].items():
            catalog += f"        if jEqual(tag,{name!r}):\n            return {n}\n"
    catalog += "    return bpFault(2)\n"
    constants = {**vars(abi), "NULL":1, "CURSOR":900000, "WORK":900001,
                 "FRAME_LIMIT":TARGET["limits"]["maxFrameBytes"]}
    return functions(BASE+catalog+LIVE+FRAME+STATIC+VERIFY+ROLES,constants)


BASE = '''
def bpFault(code):
    if not rd(FAULT):
        wr(FAULT,code)
    return 0

def bpSameIndex(a,b):
    return a==b

def bpWork(cost):
    left=rd(WORK)
    if left<cost:
        return bpFault(1)
    wr(WORK,left-cost)
    return 1

def bpMax(a,b):
    return a if a>b else b

def bpRound(n,a):
    if a<=1:
        return n
    remainder=n
    power=a
    while power<=2147483647 and power+power<=n:
        power=power+power
    while remainder>=a:
        if power<=remainder:
            remainder=remainder-power
        else:
            power=a
            while power<=2147483647 and power+power<=remainder:
                power=power+power
    if remainder:
        return n+(a-remainder)
    return n

def bpDecl(oir,t):
    q=jGet(t,"nominal")
    for d in values(jGet(oir,"types")):
        k=jGet(d,"key")
        if jEqual(jAt(k,2),jGet(q,"def")) and jEqual(jAt(k,1),jGet(q,"module")) and jEqual(jAt(k,0),jGet(q,"project")):
            return d
    return bpFault(2)

def bpFind(oir,id):
    for f in values(jGet(oir,"functions")):
        if jEqual(jGet(f,"id"),id):
            return f
    return bpFault(17)

def bpBase(t):
    while jGet(t,"array"):
        t=jGet(t,"element")
    return t

def bpSize(oir,t):
    base=bpBase(t)
    if jKind(base)==STRING:
        total=bpScalarSize(base)
    elif jGet(base,"place") or jGet(base,"ref"):
        total=8
    elif jGet(base,"result"):
        total=4 if bpSmallForm(jGet(base,"result")) else 8
    else:
        total=jNum(jGet(bpDecl(oir,base),"size"))
    if not total:
        return 0
    row=t
    while jGet(row,"array"):
        if not jNum(jGet(row,"array")):
            return 0
        row=jGet(row,"element")
    while jGet(t,"array"):
        total=total*jNum(jGet(t,"array"))
        t=jGet(t,"element")
    return total

def bpAlign(oir,t):
    t=bpBase(t)
    if jKind(t)==STRING:
        return bpScalarAlign(t)
    if jGet(t,"place") or jGet(t,"ref"):
        return 8
    if jGet(t,"result"):
        return 4
    return jNum(jGet(bpDecl(oir,t),"align"))

def bpField(oir,t,name,offset):
    while jGet(t,"place") or jGet(t,"ref"):
        t=jGet(t,"place") if jGet(t,"place") else jGet(t,"to")
    pos=0
    for f in values(jGet(bpDecl(oir,t),"fields")):
        ft=jGet(f,"type")
        pos=bpRound(pos,bpAlign(oir,ft))
        if jEqual(jGet(f,"id"),name):
            return pos if offset else ft
        pos=pos+bpSize(oir,ft)
    return bpFault(2)

def bpFieldOffset(oir,t,name):
    return bpField(oir,t,name,1)

def bpFieldType(oir,t,name):
    return bpField(oir,t,name,0)

def bpIndirect(oir,t):
    if jGet(t,"nominal"):
        return jEqual(jGet(bpDecl(oir,t),"kind"),"record")
    return jGet(t,"array")!=0 or (jGet(t,"result")!=0 and not bpSmallForm(jGet(t,"result")))

def bpAbi(oir,sig):
    rt=jGet(sig,"result")
    hidden=bpIndirect(oir,rt)
    slot=hidden
    args=[]
    for p in values(jGet(sig,"parameters")):
        row={"id":jGet(p,"id")}
        if jEqual(jGet(p,"type"),"Unit"):
            jPut(row,"kind","unit")
        else:
            if slot<6:
                jPut(row,"kind","register")
                jPut(row,"reg",bpArgReg(slot))
            else:
                jPut(row,"kind","stack")
                jPut(row,"offset",jUint(16+(slot-6)*8))
            slot=slot+1
        jPush(args,row)
    return {"arguments":args,"result":"hidden" if hidden else ("unit" if jEqual(rt,"Unit") else "direct"),"stackBytes":jUint((slot-6)*8 if slot>6 else 0)}
'''
