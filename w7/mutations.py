"""Independent semantic perturbations at different occurrences in generated, retained programs."""
from copy import deepcopy
import struct
from pathlib import Path
from w6.common import ROOT,Issue,parse,sha,wire
from w6.evidence import publish
from w6.ir import check as ir
from w6.machine import check as machine
from w6.canonical import digest
from .runner import HERE

# Three different source programs per rule; select actual operations carrying the obligation.
RULES={
 "drop-port":("sir","SIREffect"), "erase-result-error":("sir","SIRError"),
 "borrow-mode":("sir","BorrowMode"),"forget-consumption":("sir","OwnershipContinuity"),
 "result-type":("sir","SIRType"), "wrong-branch":("oir","CFGTarget"),
 "forget-last-store":("oir","Dependency.memory"),"erase-input":("oir","SSAData"),
 "call-abi":("mir","MachineABI"),"target-instruction":("mir","MachineBranch"),
 "wrong-source-node":("mir","MachineOrigin"),"entry-address":("elf","MachineEntry")}


def patches(doc,rule):
    for fi,f in enumerate(doc["functions"]):
        path=["functions",fi]
        if rule=="call-abi" and f["plan"]["abi"]["arguments"]:
            yield path+["plan","abi","arguments"], []
        if rule=="wrong-branch":
            for i,e in enumerate(f["edges"]):
                alt=next((b["id"] for b in f["blocks"] if b["id"]!=e["to"]),None)
                if alt:yield path+["edges",i,"to"],alt
        for bi,b in enumerate(f["blocks"]):
            bp=path+["blocks",bi]
            if "instructions" in b:
                for i,n in enumerate(b["instructions"]):
                    p=bp+["instructions",i]
                    if rule=="target-instruction" and b["successors"] and n["mnemonic"].startswith("j"):
                        yield p+["operands",0],next(k["label"] for k in f["blocks"] if k["label"]!=n["operands"][0])
                    if rule=="wrong-source-node" and n["dependencyRef"]:
                        yield p+["origin","sourceNode"],"absent.source"
                continue
            for ni,n in enumerate([*b["operations"],b["terminator"]]):
                p=bp+(["operations",ni] if ni<len(b["operations"]) else ["terminator"])
                op=n.get("op",n.get("opcode"))
                if rule=="drop-port" and op.startswith("port.") and n["effects"]:yield p+["effects"],[]
                if rule=="erase-result-error" and n["errors"]:yield p+["errors"],[]
                if rule=="borrow-mode" and op in ("borrow.read","borrow.write"):
                    yield p+["type","ref"],"write" if op=="borrow.read" else "read"
                if rule=="forget-consumption" and op=="move" and n["memory"] and n["memory"]["before"]!=n["memory"]["after"]:
                    # Invalidate the next program point's incoming ownership facts.
                    yield p+["memory","before"],[]
                if rule=="result-type" and op.startswith(("u8.","u32.")) and n["type"]!="Unit":yield p+["type"],"Unit"
                if rule=="forget-last-store" and n["memory"] and any(r["reachingWrites"] for r in n["memory"]["reads"]):
                    yield p+["dependencies","memory"],[]
                if rule=="erase-input" and n["dependencies"]["data"]:yield p+["dependencies","data"],[]


def run():
    subjects=sorted((ROOT/"w6/artifacts/generated").glob("g*/program.manifest.json"))
    counts={r:0 for r in RULES}
    rows=[]
    for side in subjects:
        m=parse(side.read_bytes()); folder=side.with_name("program.build")
        fs={n:(folder/n).read_bytes() for n in m["intermediates"]}
        pkg=parse(fs["sources.json"]); image=side.with_name("program").read_bytes()
        for rule,(stage,expected) in RULES.items():
            if counts[rule]>=3:continue
            files=dict(fs);man=deepcopy(m);raw=image
            if stage=="elf":
                # Interior address of the real hosted entry; no altered image is executed.
                pos=24;original=struct.unpack_from("<Q",raw,pos)[0];new=original+counts[rule]+1
                raw=raw[:pos]+struct.pack("<Q",new)+raw[pos+8:];man["artifactHash"]=sha(raw)
                path=["ELF","e_entry"]; altered=sha(raw)
            else:
                key="module."+stage
                doc=parse(files[key])
                edit=next(patches(doc,rule),None)
                if edit is None:continue
                path,new=edit
                parent=doc
                for k in path[:-1]:parent=parent[k]
                original=parent[path[-1]]
                if original==new:continue
                parent[path[-1]]=new
                h=stage+"Hash";doc[h]=digest(stage,{k:v for k,v in doc.items() if k!=h})
                man[h]=doc[h];files[key]=wire(doc);altered=sha(files[key]);man["intermediates"][key]=altered
            try:
                if stage=="elf":machine(stage,man,files,raw)
                else:ir(stage,pkg,files,man)
            except Issue as e:
                status=e.status;code=e.code;detail=e.detail
            else:
                status="Accepted";code=None;detail="mutation escaped"
            rows.append(dict(rule=rule,subject=side.parent.name,revision=m["revision"],artifactHash=m["artifactHash"],
                             stage=stage,path=path,before=original,after=new,changedHash=altered,actual=status,
                             expectedStatus="Rejected",expectedCode=expected,code=code,detail=detail))
            counts[rule]+=1
    success=all(n==3 for n in counts.values()) and all(r["actual"]=="Rejected" and r["code"]==r["expectedCode"] for r in rows)
    result={"status":"Accepted" if success else "Rejected","counts":counts,"rows":rows,"mutatedELFsExecuted":0}
    publish(HERE/"results/mutations.json",result)
    print(result["status"],counts,[(r["rule"],r["code"]) for r in rows if r["code"]!=r["expectedCode"]])
    return success


if __name__=="__main__":
    raise SystemExit(0 if run() else 1)

