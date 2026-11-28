"""Independently check the submitted physical plan. No calls to selection or allocation."""
import json
from functools import cache
from pathlib import Path

from jsonschema import Draft202012Validator
from w1.wire import Where
from .allocation_check import check_plan
from .codegen import emit, validate_artifact
from .control import check_paths, structural
from .isa import ABI, PROFILE, IDENT, describe, function_symbol
from .layout import check_stack_paths
from .model import HEADER, codecs, origin, point_index, static_images, symbol_tables
from .semantic_checks import check_operations
from .transfers import check_transfers
from .wire import BACKEND, FORMAT, MAX_BYTES, Problem, bounded_tree, cj1, mir_hash, same


@cache
def schema():
    return Draft202012Validator(json.loads(Path(__file__).with_name("mir-1.schema.json").read_bytes()))


def check_mir(m,oir,budget,*,decode=True):
    from .machine_checks import check_machine
    bounded_tree(m,budget)
    if type(m) is not dict:
        raise Problem("InvalidMIR","machine artifact must be an object")
    if len(cj1.wire(m))>MAX_BYTES:raise Problem("ResourceLimit","MIR size limit")
    for k,v in (("format",FORMAT),("backend",BACKEND),("isa",PROFILE),("abi",ABI)):
        same(m.get(k),v,"registered machine profile","/"+k,"UnsupportedProfile")
    same(m["mirHash"],mir_hash(m),"canonical MIR digest","/mirHash","Integrity")
    if oir is not None:
        for k in HEADER:
            same(m[k],oir[k],"exact operational identity and profile","/"+k,"SnapshotMismatch")
    same(m["codecs"],codecs(),"frozen W0 Result register/out8 codes, widths and alignment","/codecs","InvalidResultCodec")
    keys=[tuple(f["id"]) for f in m["functions"]]
    if len(keys)!=len(set(keys)):raise Problem("InvalidSymbol","duplicate function identity","/functions")
    source_functions={} if oir is None else {tuple(f["id"]):f for f in oir["functions"]}
    if oir is not None:
        same(keys,list(source_functions),"complete operational function sequence","/functions","InvalidOrigin")
        same(m["statics"],static_images(oir),"static initializer bytes and alignment","/statics","InvalidStatic")
    projects={p["input"]["id"]:p for p in m["projects"]}
    total=0; anchors=0; groups=set(); all_labels=set();plans={}
    for f in m["functions"]:
        key=tuple(f["id"]); prefix="/functions/"+"/".join(key)
        same(f["symbol"],function_symbol(key),"function symbol encoding",prefix,"InvalidSymbol")
        sf=source_functions.get(key); points=point_index(sf) if sf is not None else {}
        if sf is not None:
            same(f["signature"],sf["signature"],"source ABI signature",prefix,"InvalidABI")
            same(f["effects"],sf["effects"],"transitive source effects",prefix,"EffectMismatch")
            same(sorted(f["dependencyMap"]),sorted(points),"all and only source occurrences",prefix,"InvalidOrigin")
            for node,record in f["dependencyMap"].items():
                src=points[node]
                same(record,{k:src[k] for k in ("opcode","dependencies","accesses","effects","errors","halts","origin")},
                     "machine obligation retains typed OIR effects/rights/order",prefix+"/"+node,"DependencyMismatch")
            check_plan(sf,oir,f["plan"],budget=budget)
        for b in f["blocks"]:
            label=b["label"]; anchors+=len(b["anchors"])
            if not IDENT.fullmatch(label) or not label.startswith(".L"+f["symbol"]+"_") or label in all_labels or label!=b["id"]:
                raise Problem("InvalidSymbol","unique function-local block symbol",prefix,actual=label)
            all_labels.add(label)
            for j,n in enumerate(b["instructions"]):
                total+=1
                if total>budget:raise Problem("ResourceLimit","total machine instruction budget",prefix)
                mid=label+"."+str(j)
                same(n["id"],mid,"position identifies machine instruction",prefix,"InvalidOrigin")
                meta=describe(n["mnemonic"],n["operands"])
                for k,val in meta.items():
                    same(n[k],val,"registered machine semantics: "+k,mid+"/"+k,"InvalidMachineOp")
                ref=n["dependencyRef"]
                if sf is not None:
                    if ref is not None and ref not in points:
                        raise Problem("InvalidOrigin","unresolved OIR origin",mid,actual=ref)
                    same(n["origin"],origin(sf,b,mid,meta["opID"],points.get(ref),projects),
                         "qualified origin at machine instruction",mid,"InvalidOrigin")
                elif n["origin"]["mirNode"]!=mid or n["origin"]["oirNode"]!=ref or n["origin"]["machineOp"]!=n["opID"]:
                    raise Problem("InvalidOrigin","machine origin consistency",mid)
                groups.add(meta["opID"])
        structural(f["blocks"])
        if sf is not None:
            try:
                check_paths(f,sf,budget)
                check_machine(f,sf,oir)
                check_transfers(f,sf,oir)
                check_operations(f,sf,oir)
            except Problem as exc:
                exc.at=Where(m["revision"],key[1],key[2])
                raise
            plans[key]=f["plan"]
    syms,rels=symbol_tables(m["functions"],m["statics"])
    same(m["symbols"],syms,"declared machine symbols","/symbols","InvalidSymbol")
    same(m["relocations"],rels,"typed relocation requirements","/relocations","InvalidRelocation")
    error=next(schema().iter_errors(m),None)
    if error:
        path="/"+"/".join(map(str,error.absolute_path))
        raise Problem("InvalidMIR","MIR/1 schema constraint "+str(error.validator),path)
    if oir is None:
        raise Problem("InvalidEvidence","source-relative machine admission requires previously accepted OIR","/oirHash")
    paths=check_stack_paths(oir,plans)
    for f in m["functions"]:
        same(f["stackPathBytes"],paths[tuple(f["id"])],"maximum physical call-chain consumption",
             f["symbol"],"InvalidFrame")
    verdict={"status":"Accepted","revision":m["revision"],"root":m["root"],"oirHash":m["oirHash"],
             "mirHash":m["mirHash"],"instructions":total,"anchors":anchors,"machineOps":sorted(groups)}
    if decode:
        evidence=validate_artifact(emit(m),m)
        if evidence["status"]!="Accepted":
            d=evidence["diagnostic"]
            raise Problem(d["code"],d["rule"],d["field"],d["expected"],d["actual"])
        verdict["decoding"]={k:v for k,v in evidence.items() if k!="fragment"}
    return verdict
