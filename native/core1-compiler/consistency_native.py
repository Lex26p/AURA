"""Validate the real structured lowering path before publication and on re-verification."""
import json
from pathlib import Path

from consistency_machine import linked_symbols, read_machine, require
from consistency_operands import inspect_function
from consistency_trace import at
from publication import canonical, digest, file_hash


FILES=("lowering-map.json","native-control.json","native-machine.json")


def schema(plan,sir):
    types=plan["types"]
    require(sir["types"]==types,"StageLayoutMismatch","types","semantic layout / SIR layout")
    funcs={f["id"]:f for f in plan["functions"]}
    require(len(sir["functions"])==len(funcs) and {f["instance"] for f in sir["functions"]}==set(funcs),
            "StageSymbolMismatch","SIR","function set")
    for view in sir["functions"]:
        f=funcs[view["instance"]]
        where=f["definition"]
        for key in ("params","locals","result"):
            require(view[key]==f[key],"StageTypeMismatch",where,key)
        for key in ("abi","parameterModes","resultMode"):
            require(view[key]==f[key],"StageABIMismatch",where,key)
        for key in ("effects","directEffects"):
            require(view[key]==f[key],"StageEffectMismatch",where,key)
        require(len(view["operations"])==len(f["operations"]),"StageControlMismatch",where,"operation count")
        for r,s in zip(f["operations"],view["operations"]):
            owner=r["id"]
            require(r["effects"]==s["effects"],"StageEffectMismatch",owner,"operation effect")
            require(r["inputs"]==s["inputs"] and r["result"]==s["result"],"StageTypeMismatch",owner,"typed operands")
            require(r==s and at(f["body"],r["path"])[0]==r["opcode"],"StageControlMismatch",owner,"operation identity")
    require(sir["parent"]==digest(canonical(plan)),"StageTypeMismatch","SIR","parent plan")
    return funcs


def carrier(plan,sir,trace,work):
    return {"format":"AURA.Core1.LoweringMap/1","parent":digest(canonical(sir)),
            "assembly":file_hash(work/"structured.s"),"functions":trace,
            "effects":{r["id"]:r["effects"] for f in plan["functions"] for r in f["operations"] if r["effects"]}}


def observe(work,plan,sir,image,mapping):
    targets=schema(plan,sir)
    expected=carrier(plan,sir,mapping["functions"],work)
    require(mapping["effects"]==expected["effects"],"StageEffectMismatch","carrier","effectful occurrences")
    require(mapping==expected and set(mapping["functions"])==set(targets),
            "StageControlMismatch","carrier","parent SIR / source / function set")
    obj,labels,by_line=read_machine(work)
    symbols=linked_symbols(image,obj)
    control={"format":"AURA.Core1.NativeControl/1","parent":digest(canonical(mapping)),"functions":{}}
    machine={"format":"AURA.Core1.NativeMachine/1","object":file_hash(work/"structured.o"),
             "image":file_hash(image),"functions":{}}
    edges_by_owner={}
    for name,fn in targets.items():
        cfg,body=inspect_function(plan,fn,mapping["functions"][name],labels,by_line,obj,symbols,targets,edges_by_owner)
        control["functions"][name]=cfg
        machine["functions"][name]=body
    machine["parent"]=digest(canonical(control))
    return control,machine


def summary(mapping,control,machine):
    return {"functions":len(control["functions"]),
            "operations":sum(len(f["visited"]) for f in mapping["functions"].values()),
            "branches":sum(len(f["edges"]) for f in control["functions"].values()),
            "relocations":sum(len(f["relocations"]) for f in machine["functions"].values()),
            "applicationFunctionBytes":sum(f["size"] for f in machine["functions"].values())}


def attest(work,plan,sir,image,trace):
    mapping=carrier(plan,sir,trace,work)
    control,machine=observe(work,plan,sir,image,mapping)
    paths=[work/name for name in FILES]
    for path,data in zip(paths,(mapping,control,machine)):
        path.write_bytes(canonical(data))
    return paths,summary(mapping,control,machine)


def verify(work,plan,sir,image):
    """Recheck admitted types, emitted ABI/CFG, relocations and final RX bytes."""
    work,image=Path(work),Path(image)
    mapping,claimed_control,claimed_machine=(json.loads((work/name).read_bytes()) for name in FILES)
    ctrl,machine=observe(work,plan,sir,image,mapping)
    require(ctrl==claimed_control,"StageControlMismatch","native-control","decoded branches / parent")
    for name,rows in machine["functions"].items():
        claimed=claimed_machine.get("functions",{}).get(name,{})
        require(rows["symbol"]==claimed.get("symbol"),"StageSymbolMismatch",name,"machine symbol")
        require(rows["argumentFrames"]==claimed.get("argumentFrames"),"StageOperandMismatch",name,"argument table")
        require(rows["relocations"]==claimed.get("relocations"),"StageRelocationMismatch",name,"object relocations")
        if "directDestination" in rows:
            require(canonical(rows["directDestination"]) == canonical(claimed.get("directDestination")),
                    "StageObjectMismatch",name,"direct destination decoded range / source operand")
    require(machine==claimed_machine,"StageObjectMismatch","native-machine","linked image / operands / spans")
    return summary(mapping,ctrl,machine)
