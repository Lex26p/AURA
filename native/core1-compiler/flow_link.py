"""Check flow control and call targets in W5, then link the admitted object bytes."""
from collections import Counter
import json
from pathlib import Path
import shutil

from allocation_link import CC_FLAGS, LD_FLAGS, RUNTIME, checked, command, inspect_image, symbol
from flow_backend import BRIDGE, names
from frontend import Diagnostic
from publication import file_hash
from w5 import elf

HOST_SOURCES=("flow_link.py","allocation_link.py","allocation_carrier.py","slice_carrier.py")

def require(ok,detail):
    if not ok:
        raise Diagnostic("FlowBackendMismatch",detail,"backend","sir")


def targets(term):
    if term["op"]=="vec.remove.checked": return [term[k] for k in ("ok","empty","error")]
    if term["op"]=="return": return []
    if term["op"] in ("jump","unpack"): return [term["to"]]
    if term["op"]=="branch": return [term["then"],term["else"]]
    if term["op"] in ("read","vec.push","vec.take","vec.remove","size.convert","size.add","size.mul",
                      "lease.create","vec.create","drop.checked","release.retry"): return [term["ok"],term["error"]]
    if term["op"]=="match": return [arm["to"] for arm in term["arms"]]
    raise ValueError("unknown flow control transfer")


def first_source_blocks(cfg,markers,label):
    """Collapse machine-independent administrative blocks, retaining loop backedges."""
    pending=list(cfg[label])
    seen=set()
    found=set()
    while pending:
        block=pending.pop()
        if block in markers: found.add(block)
        elif block not in seen:
            seen.add(block)
            pending.extend(cfg[block])
    return found


def verify_graph(plan,ir):
    physical=json.loads((ir/"module.oir").read_bytes())
    machine=json.loads((ir/"module.mir").read_bytes())
    require(machine["oirHash"]==physical["oirHash"],"OIR to MIR identity")
    names_by_id=names(plan)
    pid=physical["project"]
    oirs={tuple(f["id"][1:]):f for f in physical["functions"]}
    mirs={tuple(f["id"][1:]):f for f in machine["functions"]}
    physical_names=set(names_by_id.values())
    result={}
    for fn in plan["functions"]:
        ident=fn["id"]
        key=names_by_id[ident]
        oir,mr=oirs[key],mirs[key]
        labels={b["id"]:"source"+str(i) for i,b in enumerate(fn["blocks"])}
        edges=oir["cfg"]["successors"]
        markers=set(labels.values())
        calls=Counter()
        successors={}
        for b in fn["blocks"]:
            expect={labels[e["block"]] for e in targets(b["term"])}
            observed=first_source_blocks(edges,markers,labels[b["id"]])
            require(observed==expect,{"function":ident,"block":b["id"],"reason":"OIR successor set"})
            successors[b["id"]]=sorted(e["block"] for e in targets(b["term"]))
            calls.update(names_by_id[op["function"]] for op in b["ops"] if op["op"]=="call")
        actual=Counter(tuple(op["callee"][1:]) for b in oir["blocks"] for op in b["operations"]
                       if op["opcode"]=="call" and tuple(op["callee"][1:]) in physical_names)
        require(actual==calls,{"function":ident,"reason":"OIR calls"})
        callees={symbol(pid,*value) for value in physical_names}
        expected=Counter({symbol(pid,*name):count for name,count in calls.items()})
        emitted=Counter(ins["operands"][0] for b in mr["blocks"] for ins in b["instructions"]
                        if ins["mnemonic"]=="call" and ins["operands"][0] in callees)
        require(expected==emitted,{"function":ident,"reason":"MIR calls"})
        result[ident]={"symbol":mr["symbol"],"sourceSuccessors":successors,
                       "calls":dict(sorted(emitted.items())),"oirBackedges":oir["cfg"]["backedges"]}
    return result


def link(work,ir,w5,model,plan):
    work,ir=Path(work).resolve(),Path(ir).resolve()
    pid=model["project"]["id"]
    graph=verify_graph(plan,ir)
    bridge,=[k+".o" for k,v in w5["units"].items() if v==[pid,BRIDGE]]
    from flow_backend import platform_abi
    abi=platform_abi(model)
    owned=any(cap["id"]=="generic-ownership" for cap in model["project"]["requires"])
    aliases={symbol(pid,BRIDGE,k):meta[0] for k,meta in abi.items()}
    units={}
    order=w5["objectOrder"]
    checked(set(order)==set(w5["objects"]) and len(order)==len(set(order)) and bridge in order,"flow W5 object set")
    for name in order:
        path=ir/name
        checked(path.name==name and file_hash(path)==w5["objects"][name],"flow object identity "+name)
        obj=elf.File(path.read_bytes(),1)
        if name==bridge:
            declared={s.name for s in obj.by_name.values() if s.binding==1 and s.section!="UND"}
            checked(declared==aliases.keys(),"flow adapter symbol set")
        else:
            units[name]=obj
    tools={k:Path(shutil.which(k)).resolve(strict=True) for k in ("cc","ld","nm")}
    sources=[RUNTIME/"flow.c"]
    if owned: sources.append(RUNTIME/"owned_storage.c")
    script=Path(__file__).with_name("allocation.ld")
    image=work/"flow-program"
    objects=[]
    for source in sources:
        obj=work/(source.stem+"-runtime.o")
        command([tools["cc"],*CC_FLAGS,source,"-o",obj],work)
        checked(not command([tools["nm"],"-u",obj],work).strip(),"freestanding flow platform "+source.name)
        objects.append(obj)
    bind=["--defsym="+alias+"="+impl for alias,impl in aliases.items()]
    command([tools["ld"],*LD_FLAGS,"-T",script,*bind,*(ir/n for n in units),*objects,"-o",image],work)
    validation=inspect_image(image,tools["nm"],units,aliases,w5["entrySymbol"])
    return image,{"format":"AURA.Core1.FlowLink/1","carrierBuildID":w5["buildID"],"carrierELF":w5["artifactHash"],
                  "objectHashes":w5["objects"],"declarationObject":{"name":bridge,"hash":w5["objects"][bridge]},
                  "applicationObjects":list(units),"runtimeObject":file_hash(objects[0]),"artifactHash":file_hash(image),
                  **({"ownedRuntimeObject":file_hash(objects[1])} if owned else {}),
                  "sources":{p.name:file_hash(p) for p in [*sources,script]},"ccFlags":CC_FLAGS,"ldFlags":LD_FLAGS,
                  "tools":{k:{"hash":file_hash(p),"version":command([p,"--version"],work).splitlines()[0]}
                           for k,p in tools.items()},"validation":validation,"functions":graph}
