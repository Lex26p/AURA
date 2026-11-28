"""Rehashed corruptions of MIR. Some keep instruction metadata internally consistent."""
import copy
import hashlib
import json

from w4.isa import describe


CASES={
    "wrong-register":"history", "interference":"pressure", "operand-size":"history",
    "unknown-opcode":"history", "unsupported-isa":"history", "stack-alignment":"arguments",
    "stack-slot":"pressure", "bad-call":"arguments", "bad-ret":"arguments",
    "missing-overflow-check":"arithmetic", "missing-external-effect":"notify",
    "dependent-order":"history", "branch-target":"swap", "origin":"history",
    "oir-hash":"history", "snapshot":"history", "result-codec":"arithmetic",
    "coherent-wrong-immediate":"imported", "removed-memory-dependency":"history",
    "removed-error-dependency":"arithmetic", "removed-effect-dependency":"notify",
}


EXPECTED_CODES={
    "wrong-register":"InvalidTransfer", "interference":"InvalidAllocation",
    "operand-size":"InvalidMachineOp", "unknown-opcode":"InvalidMachineOp", "unsupported-isa":"UnsupportedISA",
    "stack-alignment":"InvalidFrame", "stack-slot":"InvalidStackSlot",
    "bad-call":"InvalidCall", "bad-ret":"InvalidTransition", "missing-overflow-check":"NumericLowering",
    "missing-external-effect":"InvalidExternalEffect", "dependent-order":"InvalidObservationOrder",
    "branch-target":"InvalidTransition", "origin":"InvalidOrigin", "oir-hash":"SnapshotMismatch",
    "snapshot":"SnapshotMismatch", "result-codec":"InvalidResultCodec",
    "coherent-wrong-immediate":"InvalidReturn","removed-memory-dependency":"DependencyMismatch",
    "removed-error-dependency":"DependencyMismatch", "removed-effect-dependency":"DependencyMismatch",
}


def wire_hash(m):
    blob=json.dumps({k:v for k,v in m.items() if k!="mirHash"},ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
    return "sha256:"+hashlib.sha256(b"aura:mir:1\0"+blob).hexdigest()


def patch_op(n, mnemonic, operands):
    n.update(mnemonic=mnemonic, operands=operands, **describe(mnemonic,operands))
    n["origin"]["machineOp"]=n["opID"]


def corruption(good, name):
    graph=copy.deepcopy(good)
    fn=next(f for f in graph["functions"] if f["id"][-1]=="run")
    ns=[i for b in fn["blocks"] for i in b["instructions"]]
    pick=lambda pred:next(n for n in ns if pred(n))
    plan=fn["plan"]
    if name=="wrong-register":
        n=pick(lambda n:n["origin"].get("sourceOp")=="ref.store" and n["mnemonic"]=="mov" and
               n["operands"][1] in ("edx","eax","ecx","r11d","r10d","esi","edi") and "[" in n["operands"][0])
        src=n["operands"][1]
        patch_op(n,"mov",[n["operands"][0],"ecx" if src!="ecx" else "eax"])
    elif name=="interference":
        homes=plan["values"]
        for v,adj in plan["interference"].items():
            pair=next((w for w in adj if homes[v]["kind"]=="reg" and homes[w]["kind"]=="reg"),None)
            if pair:
                homes[pair]=copy.deepcopy(homes[v])
                break
        else:
            raise AssertionError("fixture didn't exercise two interfering register homes")
    elif name=="operand-size":
        n=pick(lambda n:len(n["widths"])>0)
        n["widths"][0]=128
    elif name=="unknown-opcode":
        ns[0]["opID"]="X64.99999"
    elif name=="unsupported-isa":
        ns[0]["mnemonic"]="vaddps"
    elif name=="stack-alignment":
        plan["frameBytes"]+=8
    elif name=="stack-slot":
        s=next(v for v in plan["slots"].values() if v["size"]>0)
        s["offset"]=plan["frameBytes"]+s["size"]
    elif name=="bad-call":
        n=pick(lambda n:n["mnemonic"]=="call")
        target=next(f["symbol"] for f in graph["functions"] if f["id"][-1]=="arg1")
        patch_op(n,"call",[target])
        for r in graph["relocations"]:
            if r["node"]==n["id"]:
                r["symbol"]=target
    elif name=="bad-ret":
        n=pick(lambda n:n["mnemonic"]=="ret")
        patch_op(n,"mov",["eax","eax"])
    elif name=="missing-overflow-check":
        n=pick(lambda n:n["origin"].get("sourceOp")=="u8.mul.checked" and n["mnemonic"]=="cmp")
        patch_op(n,"cmp",["eax","eax"])
    elif name=="missing-external-effect":
        n=pick(lambda n:n["origin"].get("sourceOp")=="port.emit034" and n["mnemonic"]=="syscall")
        patch_op(n,"mov",["eax","eax"])
    elif name=="dependent-order":
        for block in fn["blocks"]:
            seq=block["instructions"]
            first=[i for i,n in enumerate(seq) if n["origin"]["oirNode"]=="op:write"]
            last=[i for i,n in enumerate(seq) if n["origin"]["oirNode"]=="op:after"]
            if first and last:
                assert first[-1]+1==last[0]
                seq[first[0]:last[-1]+1]=[seq[i] for i in last+first]
                for index,ins in enumerate(seq):
                    ins["id"]=block["id"]+"."+str(index)
                    ins["origin"]["mirNode"]=ins["id"]
                break
        else:
            raise AssertionError("adjacent dependent load/store groups missing")
    elif name=="branch-target":
        n=pick(lambda n:n["mnemonic"]=="jmp")
        target=next(b["label"] for b in fn["blocks"] if b["label"]!=n["operands"][0])
        patch_op(n,"jmp",[target])
    elif name=="origin":
        n=pick(lambda n:n["origin"]["sourceNode"] is not None)
        n["origin"]["sourceNode"]="unrelated"
    elif name in ("oir-hash","snapshot"):
        graph["oirHash" if name=="oir-hash" else "root"]="sha256:"+"f"*64
    elif name=="result-codec":
        graph["codecs"]["U8.Overflow"]["err"]["Overflow"]=257
    elif name=="coherent-wrong-immediate":
        n=pick(lambda n:n["mnemonic"]=="mov" and n["operands"][-1] in ("178","247"))
        patch_op(n,"mov",[n["operands"][0],"193"])
    elif name.startswith("removed-"):
        group=name.split("-")[1]
        rec=next(v for v in fn["dependencyMap"].values() if v["dependencies"].get(group))
        rec["dependencies"][group].pop()
    else:
        raise AssertionError(name)
    graph["mirHash"]=wire_hash(graph)
    if graph["mirHash"]==good["mirHash"]:
        raise AssertionError("mutation was ineffective: "+name)
    return graph
