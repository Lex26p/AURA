"""Canonical Core0 lowering and independent operational validation entry points."""
import json
from pathlib import Path

from native.semantic.memory_codegen import functions
from .oir_calls import CALLS
from .oir_dependencies import DEPENDENCIES
from .oir_graph import GRAPH
from .oir_flow import FLOW
from .oir_memory import MEMORY


MAIN = '''
def boSemantic(s):
    out=boPick(s,["project","revision","root","sirHash","projects","modules","types","languageProfile","targetProfile","schemaVersions","importGraph","exportIndex","originMap"])
    jPut(out,"format","AURA.OIR/1")
    jPut(out,"lowering","Core0.SIR1-OIR1/1")
    return out

def boProjectRoot(sir,sf):
    pid=jAt(jGet(sf,"id"),0)
    for p in values(jGet(sir,"projects")):
        if jEqual(pid,jGet(jGet(p,"input"),"id")):
            return jGet(p,"root")
    return boStop(SnapshotMismatch)

def boFunction(sir,sf,calls):
    wr(BO_LEFT,rd(BUDGET))
    f=boGraph(sf,boProjectRoot(sir,sf),calls)
    if rd(FAULT):
        return 0
    derived=boFlow(f)
    if not jEqual(derived,jGet(f,"cfg")):
        return boStop(InvalidOIR)
    jPut(f,"cfg",derived)
    wr(BO_LEFT,rd(BUDGET))
    boDecorate(f,0)
    return f

def boHash(oir):
    body=jCopy(oir)
    jDel(body,"oirHash")
    return jDigest("oir",body)

def boBuild(sir):
    wr(BO_LEFT,rd(BUDGET))
    if not jEqual(jGet(sir,"format"),"AURA.SIR/1"):
        return boStop(InvalidOIR)
    calls=boSummaries(sir)
    out=boSemantic(sir)
    fs=[]
    for sf in values(jGet(sir,"functions")):
        jPush(fs,boFunction(sir,sf,calls))
        if rd(FAULT):
            return 0
    jPut(out,"functions",fs)
    jPut(out,"oirHash",jDigest("oir",jCopy(out)))
    return out

def boEqualExcept(a,b,keys):
    if jKind(a)!=OBJECT or jKind(b)!=OBJECT:
        return 0
    x=jCopy(a)
    y=jCopy(b)
    for k in values(keys):
        jDel(x,k)
        jDel(y,k)
    return jEqual(x,y)

def boCheckPoint(want,got,seen,local):
    if not jEqual(jGet(want,"origin"),jGet(got,"origin")):
        return boStop(InvalidOrigin)
    if not jEqual(jGet(want,"dependencies"),jGet(got,"dependencies")) or not jEqual(jGet(want,"accesses"),jGet(got,"accesses")):
        return boStop(InvalidDependency)
    if not jEqual(want,got):
        return boStop(InvalidSSA)
    for v in values(jGet(got,"operands")):
        src=jGet(local,jGet(v,"value"))
        if src and not jGet(seen,src):
            return boStop(InvalidSSA)
    id=jGet(got,"id")
    if jGet(seen,id):
        return boStop(InvalidSSA)
    jPut(seen,id,NIL)
    return 0

def boCheckBlock(want,got):
    if not boEqualExcept(want,got,["operations","terminator"]):
        return boStop(InvalidSSA)
    order=jGet(got,"operations")
    reference=jGet(want,"operations")
    if jKind(order)!=ARRAY or jLen(order)!=jLen(reference):
        return boStop(InvalidOrigin)
    local={}
    seen={}
    for n in values(reference):
        result=jGet(n,"result")
        if result!=NIL:
            jPut(local,result,jGet(n,"id"))
    for n in values(order):
        expected=boById(reference,jGet(n,"id"))
        if not expected:
            return boStop(InvalidOrigin)
        boCheckPoint(expected,n,seen,local)
        if rd(FAULT):
            return 0
    return boCheckPoint(jGet(want,"terminator"),jGet(got,"terminator"),seen,local)

def boValidateFunction(sir,sf,got,calls):
    if jKind(got)!=OBJECT or jKind(jGet(got,"blocks"))!=ARRAY or jKind(jGet(got,"edges"))!=ARRAY:
        return boStop(InvalidOIR)
    want=boFunction(sir,sf,calls)
    if not want or rd(FAULT):
        return 0
    if not jEqual(boFlow(got),jGet(got,"cfg")):
        return boStop(InvalidOIR)
    if not boEqualExcept(want,got,["blocks"]):
        return boStop(InvalidSSA)
    blocks=jGet(got,"blocks")
    reference=jGet(want,"blocks")
    if jLen(blocks)!=jLen(reference):
        return boStop(InvalidOIR)
    for i in range(jLen(blocks)):
        boCheckBlock(jAt(reference,i),jAt(blocks,i))
        if rd(FAULT):
            return 0
    wr(BO_LEFT,rd(BUDGET))
    return boDecorate(got,1)

def boValidate(sir,oir):
    wr(BO_LEFT,rd(BUDGET))
    if not jEqual(jGet(oir,"revision"),jGet(sir,"revision")) or not jEqual(jGet(oir,"root"),jGet(sir,"root")) or not jEqual(jGet(oir,"sirHash"),jGet(sir,"sirHash")):
        return boStop(SnapshotMismatch)
    if not jEqual(jGet(oir,"originMap"),jGet(sir,"originMap")):
        return boStop(InvalidOrigin)
    if not boEqualExcept(boSemantic(sir),oir,["functions","oirHash"]):
        return boStop(InvalidOIR)
    if not jGet(oir,"oirHash"):
        return boStop(InvalidOIR)
    rows=jGet(oir,"functions")
    funcs=jGet(sir,"functions")
    if jKind(rows)!=ARRAY or jLen(rows)!=jLen(funcs):
        return boStop(InvalidOIR)
    calls=boSummaries(sir)
    for i in range(jLen(rows)):
        boValidateFunction(sir,jAt(funcs,i),jAt(rows,i),calls)
        if rd(FAULT):
            return 0
    return 0
'''


def definitions():
    from native.semantic import abi
    from . import abi as backend
    forms = json.loads((Path(__file__).resolve().parents[2]/"catalog/results.json").read_bytes())["forms"]
    payload = "def boPayloadType(form):\n"
    for row in forms:
        payload += f"    if jEqual(form,{row['id']!r}):\n        return {row['payload']!r}\n"
    payload += "    return boStop(InvalidSSA)\n"
    constants = {**vars(abi),**abi.ERROR,**backend.ERROR,"ResourceLimit":1,
                 "BOOL":abi.BOOLEAN,"NIL":1,"BO_LEFT":1_400_000,"BO_VALUES":1_400_001,"BO_POST":1_400_002}
    return functions(payload + GRAPH + CALLS + MEMORY + DEPENDENCIES + MAIN + FLOW, constants)
