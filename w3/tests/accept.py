#!/usr/bin/env python3
"""W3 black-box acceptance. Run from any directory; use --report to save evidence."""
import argparse
from collections import Counter
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
import traceback

import programs
import checks as ck
from observations import oir_run
from w1.frontend import load
from w1.wire import cj1, OPS, verify_baseline
from w2.semantic import compile_result
from w3.api import build, validate, verify_lowering
from w3.wire import Problem
from jsonschema import Draft202012Validator

ROOT=programs.ROOT
CRITERIA=["Versioned OIR/1 schema","Automatic lowering","Core0 CFG","SSA and block joins","Dominance",
          "Operands and results","Memory dependencies","Read and Write","Typed errors and first error",
          "External effects","Observable ordering","Source provenance","Independent validator","Damaged OIR rejected",
          "Verified behavior preservation","New programs","Determinism","Exact input pin","Positive tests",
          "Negative tests","Frozen W0, W1, W2","Immutable handoff to W4"]


class Corpus:
    def __init__(self,folder):
        self.tmp=Path(folder)
        self.by_sir={}
        self.named={}

    def package(self,pkg):
        path=self.tmp/(pkg["revisionID"].removeprefix("sha256:")+".cj1")
        path.write_bytes(cj1.encode(pkg))
        return self.file(path)

    def file(self,path):
        pkg=json.loads(path.read_bytes())
        inp=compile_result(load(path,revision=pkg["revisionID"]))
        return self.process(inp)

    def process(self,inp):
        if inp.sir_hash not in self.by_sir:
            product=build(inp)
            sir,oir=inp.model(),product.model()
            pin=inp.sir_hash
            for verdict in (validate(oir,sir,expected_sir_hash=pin),verify_lowering(sir,oir,expected_sir_hash=pin)):
                ck.eq(verdict["status"],"Accepted","independent pinned approval / "+repr(verdict))
            ck.eq(oir["oirHash"],ck.fresh_hash(oir),"wire identity by independent encoding")
            ck.eq(oir["sirHash"],pin,"source identity")
            ck.eq(oir["revision"],inp.revision,"pinned revision")
            ck.eq(oir["root"],inp.root,"pinned root")
            self.by_sir[pin]=inp,product,sir,oir
        return self.by_sir[inp.sir_hash]

    def get(self,name):
        if name not in self.named:
            if name in programs.EXAMPLES:
                p=ROOT/"w3/examples"/(name+".cj1")
                ck.eq(p.read_bytes(),cj1.encode(programs.EXAMPLES[name]()),"fixed fixture bytes")
                value=self.file(p)
            elif name=="piecewise":
                value=self.package(cj1.data("fixtures/positive/piecewise.json"))
            else:
                p=ROOT/"w2/examples"/(name+".cj1")
                value=self.file(p)
            self.named[name]=value
        return self.named[name]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sealed():
    report={}
    ck.eq(verify_baseline(),42,"W0 file manifest")
    report["W0"]=digest(ROOT/"manifests/baseline.json")
    for stage,pattern in [("w1",r"\| (\w+\.py) \| ([a-f0-9]{64}) \|"),
                          ("w2",r"\| `(w2/[^\x60]+\.py)` \| `([a-f0-9]{64})` \|")]:
        doc=(ROOT/(stage.upper()+"_ACCEPTANCE.md")).read_text(encoding="utf8")
        pairs=dict(re.findall(pattern,doc))
        ck.eq(len(pairs),9 if stage=="w1" else 15,"listed baseline file count")
        for name,wanted in pairs.items():
            path=ROOT/stage/name if stage=="w1" else ROOT/name
            ck.eq(digest(path),wanted,"sealed "+name)
        report[stage]=pairs
    relay=ROOT/"w2/examples/relay.sir"
    doc=(ROOT/"W2_ACCEPTANCE.md").read_text(encoding="utf8")
    for h in (digest(relay),digest(ROOT/"w2/tests/results.json"),json.loads(relay.read_bytes())["sirHash"]):
        ck.eq(h in doc,True,"W2 report binds sealed handoff "+h)
    return report


def summary(corpus,name):
    source,product,sir,oir=corpus.get(name)
    before={}
    for f in sir["functions"]:
        for b in f["blocks"]:
            for n in b["operations"]+[b["terminator"]]:
                before[(tuple(f["id"]),b["id"],n["id"])]=(n["op"],n["version"],n["origin"]["revision"])
    after={}
    roots={p["input"]["id"]:p["root"] for p in sir["projects"]}
    for f in oir["functions"]:
        for b in f["blocks"]:
            for n in b["operations"]+[b["terminator"]]:
                o=n["origin"]
                ck.eq([o["project"],o["module"],o["definition"]],f["id"],"owner identity")
                ck.eq(o["root"],roots[o["project"]],"owning project snapshot")
                ck.eq(o["sirNode"],o["node"],"direct one-to-one origin")
                after[(tuple(f["id"]),b["id"],o["node"])]=n["opcode"],n["version"],o["revision"]
    ck.eq(after,before,"exact node origins")
    return {"revision":source.revision,"root":source.root,"sirHash":source.sir_hash,"oirHash":product.oir_hash,
            "functions":len(oir["functions"]),"blocks":sum(len(f["blocks"]) for f in oir["functions"]),
            "nodes":len(after),"artifactBytes":len(product.export_result())}


def reject(corpus,key):
    label,codes=ck.MUTATIONS[key]
    _,_,sir,oir=corpus.get(label)
    bad=ck.mutate(oir,key)
    anticipated=codes
    results=[]
    for v in (validate(bad,sir,expected_sir_hash=sir["sirHash"]),
              verify_lowering(sir,bad,expected_sir_hash=sir["sirHash"])):
        ck.eq(v["status"],"Rejected","altered artifact "+key)
        diag=v["diagnostic"]
        ck.eq(diag["code"],anticipated,"specific "+key+" diagnostic "+repr(diag))
        ck.eq(bool(diag["rule"]) and bool(diag["field"]),True,"structured rule and source field for "+key)
        results.append({"code":diag["code"],"rule":diag["rule"],"field":diag["field"]})
    answer={"artifactHash":bad["oirHash"],"originalHash":oir["oirHash"],"expectedCode":anticipated,
            "validate":results[0],"verify":results[1]}
    if key in ("entire-port-operation","dependent-order"):
        args,memory=([],{}) if label=="notifications" else (["bin",21],{"bin":7})
        a=oir_run(oir,"run",args,memory)
        b=oir_run(bad,"run",args,memory)
        ck.eq(a["events"]!=b["events"],True,"observable counterexample for "+key)
        if key=="entire-port-operation": ck.eq(a["termination"],b["termination"],"return does not attest external effects")
        answer["counterexample"]={"inputs":args,"initialMemory":memory,"original":a,"damaged":b}
    return answer


def cli(corpus):
    s,prod,sir,oir=corpus.get("history")
    sirfile=corpus.tmp/"out.sir"
    oirfile=corpus.tmp/"out.oir"
    sirfile.write_bytes(s.export_result())
    oirfile.write_bytes(prod.export_result())
    pin=["--sir-hash",s.sir_hash]
    cli=[sys.executable,"-B",str(ROOT/"w3/aura.py"),"oir"]
    def invoke(args,code,seed=0):
        response=subprocess.run([*cli,*map(str,args)],cwd=ROOT,capture_output=True,timeout=120,
                                env={**os.environ,"PYTHONHASHSEED":str(seed)})
        ck.eq(response.returncode,code,"CLI exit for "+str(args)+" output "+str((response.stderr or response.stdout)[:500]))
        return response.stdout or response.stderr
    for i in (0,31,271):
        ck.eq(invoke(["build",sirfile,*pin],0,i),prod.export_result(),"determinism across independent readers")
    ck.eq(invoke(["export",sirfile,*pin],0),prod.export_result(),"CLI export bytes")
    results={}
    for action,args in [("validate",["validate",oirfile,"--source",sirfile,*pin]),
                        ("inspect",["inspect",oirfile]),("verify",["verify",sirfile,oirfile,*pin])]:
        results[action]=json.loads(invoke(args,0))
    unknown=json.loads(invoke(["validate",oirfile,"--source",sirfile],2))
    ck.eq(unknown["status"],"Unknown","no authorization pin")
    return {"processSeeds":[0,31,271],"sha256":digest(oirfile),"size":len(prod.export_result()),"actions":results,"unknown":unknown}


def growth(corpus):
    rows=[]
    for size in (2,4,8):
        pkg=programs.c.growth(size)
        path=corpus.tmp/("growth"+str(size)+".cj1")
        path.write_bytes(cj1.encode(pkg))
        start=time.perf_counter()
        s=compile_result(load(path,revision=pkg["revisionID"]))
        mid=time.perf_counter()
        product=build(s)
        done=time.perf_counter()
        v=validate(product.model(),s.model(),expected_sir_hash=s.sir_hash)
        checked=time.perf_counter()
        ck.eq(v["status"],"Accepted","growing graphs")
        model=product.model()
        rows.append({"functions":len(model["functions"]),"blocks":sum(len(f["blocks"]) for f in model["functions"]),
                     "operations":sum(len(b["operations"])+1 for f in model["functions"] for b in f["blocks"]),
                     "bytes":len(product.export_result()),"W1W2Ms":round(1000*(mid-start),3),
                     "W3WithValidationMs":round(1000*(done-mid),3),"validateMs":round(1000*(checked-done),3)})
    return rows


def run(folder):
    c=Corpus(folder)
    rows=[]
    def case(name,kind,criteria,fn):
        row={"case":name,"kind":kind,"criteria":sorted(set(criteria+[19 if kind=="positive" else 20]))}
        try:
            row["evidence"]=fn()
            row["status"]="Accepted"
        except Exception as exc:
            row["status"]="Rejected"
            row["failure"]=traceback.format_exc(limit=5)
            print(name,"FAILED",repr(exc),flush=True)
        rows.append(row)
    case("frozen-baselines","positive",[21],sealed)
    for name in programs.EXAMPLES:
        case("new-"+name,"positive",[2,3,4,6,12,16,18,22],lambda name=name:summary(c,name))
    def all_ops():
        names=set()
        for p in sorted((ROOT/"w2/examples").glob("*.cj1")):
            key=p.stem
            # Separate books even if a W2 stem reappears in a future W3 corpus.
            _,_,_,product=c.file(p)
            for f in product["functions"]:
                names.update(n["opcode"] for b in f["blocks"] for n in b["operations"]+[b["terminator"]])
        ck.eq(names,set(OPS),"every W0 OpID lowered")
        return sorted(names)
    case("registered-operations","positive",[2,3,6,15],all_ops)
    for n in ("diamond","counter","exits","parallel-edges","held-out"):
        case("cfg-ssa-"+n,"positive",[3,4,5,6],lambda n=n:ck.graph_check(c.get(n)[3],n))
    for n in ("history","record","notifications","independent","relay"):
        case("dependencies-"+n,"positive",[7,8,10,11],lambda n=n:ck.memory_checks(c.get(n)[3],n))
    diff_scope={"counter":[3,4,5],"diamond":[3,4],"parallel-edges":[3,4],"exits":[3,5],
                "held-out":[3,4,16],"independent":[6,11],"imports":[6],"errors":[9,11],
                "loop-memory":[3,4,7,8,11],"relay":[7,8,11],"history":[7,8,11],"record":[7,11],"array":[7,9],
                "ports":[9,10,11],"notifications":[9,10,11]}
    for n in [*programs.EXAMPLES,"ports","relay"]:
        case("differential-"+n,"positive",[*diff_scope[n],15],lambda n=n:ck.observe_examples(n,*c.get(n)[2:]))
    case("U8-all-256","positive",[6,9,15],lambda:ck.reference_u8(*c.get("piecewise")[2:]))
    case("U32-sealed-observations","positive",[6,9,15],lambda:ck.reference_u32(*c.get("numeric")[2:]))
    for name in ck.MUTATIONS:
        criterion={"coherent-operand-swap":6,"operand":6,"type":6,"missing-terminator":3,"branch-target":3,"memory-edge":7,"read":8,"write":8,
                   "error-edge":9,"external-effect":10,"origin":12,"source-hash":18,"revision":18,"invalid-merge":4,
                   "reaching-write":7,"snapshot-root":18,"ownership-state":7,"use-before-definition":5,
                   "non-dominating-definition":5,"dependent-order":11,"entire-port-operation":10,"publication-dependency":11}[name]
        case("tamper-"+name,"negative",[13,14,15,criterion],lambda name=name:reject(c,name))
    def schema():
        schema=json.loads((ROOT/"w3/oir-1.schema.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        check=Draft202012Validator(schema)
        check.validate(c.get("record")[3])
        wrong=copy.deepcopy(c.get("record")[3]);wrong["format"]="NotOIR"
        ck.eq(check.is_valid(wrong),False,"version discriminator")
        return {"id":schema["$id"],"digest":digest(ROOT/"w3/oir-1.schema.json")}
    case("wire-schema","positive",[1,22],schema)
    def unknown(scenario):
        _,_,s,o=c.get("history")
        if scenario=="no-pin": out=validate(o,s)
        elif scenario=="absent-source": out=validate(o)
        else: out=verify_lowering(s,o,expected_sir_hash=s["sirHash"],budget=1)
        ck.eq(out["status"],"Unknown","unknown if insufficient evidence")
        return out
    for scenario in ("no-pin","absent-source","insufficient-budget"):
        case(scenario,"negative",[13,18,22],lambda scenario=scenario:unknown(scenario))
    def new_revision():
        item=c.package(programs.held_out(173))
        return {"revision":item[0].revision,"oirHash":item[1].oir_hash,
                "observation":ck.compare(*item[2:],["gamma"],{"return":175})}
    case("fresh-combination","positive",[2,4,15,16],new_revision)
    def immutable():
        _,prod,_,o=c.get("imports")
        duplicate=prod.model();duplicate["functions"].clear()
        ck.eq(prod.model(),o,"returned copy isolates downstream modifications")
        ck.eq(type(prod.export_result()) is bytes,True,"wire immutable")
        return {"oirHash":prod.oir_hash,"format":o["format"]}
    def commute():
        _,_,sir,oir=c.get("independent")
        swapped=copy.deepcopy(oir)
        fn=ck.function(swapped)
        ops=next(b for b in fn["blocks"] if b["id"]==fn["entry"])["operations"]
        ops[0],ops[1]=ops[1],ops[0]
        swapped["oirHash"]=ck.fresh_hash(swapped)
        for verdict in (validate(swapped,sir,expected_sir_hash=sir["sirHash"]),
                        verify_lowering(sir,swapped,expected_sir_hash=sir["sirHash"])):
            ck.eq(verdict["status"],"Accepted","coherent independent swap " + repr(verdict))
        return {"original":oir["oirHash"],"swapped":swapped["oirHash"],"traces":ck.observe_examples("independent",sir,swapped)}
    case("independent-reordering","positive",[5,11,13,15],commute)
    def cfg_property():
        from cfg_property import run as measure
        return measure()
    def boundaries():
        from w3.tests.dependency_boundaries import check_boundaries
        return check_boundaries()
    case("call-halt-memory-barriers","positive",[7,8,9,10,11,15],boundaries)
    def handoff():
        from handoff import exercise
        return exercise()
    case("pinned-handoff-boundary","positive",[12,13,15,17,18,21,22],handoff)
    case("generated-CFG-property","positive",[3,4,5,6,16],cfg_property)
    case("immutable-W4-handoff","positive",[1,18,22],immutable)
    case("isolated-cli-processes","positive",[2,13,17,18,22],lambda:cli(c))
    case("growing-graphs","positive",[3,6,22],lambda:growth(c))
    return rows


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--report",type=Path)
    args=parser.parse_args()
    start=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="aura-w3-") as folder:
        rows=run(folder)
    matrix=[]
    for number,name in enumerate(CRITERIA,1):
        group=[r for r in rows if number in r["criteria"]]
        verdict="Accepted" if group and all(r["status"]=="Accepted" for r in group) else "Rejected" if group else "Unknown"
        matrix.append({"id":number,"criterion":name,"status":verdict,"cases":[r["case"] for r in group]})
    ok=all(r["status"]=="Accepted" for r in [*rows,*matrix])
    report={"status":"Accepted" if ok else "Rejected","counts":dict(Counter(r["status"] for r in rows)),
            "distro":platform.freedesktop_os_release().get("PRETTY_NAME"),"platform":platform.platform(),
            "python":platform.python_version(),"elapsedSeconds":round(time.perf_counter()-start,3),
            "criteria":matrix,"scenarios":rows}
    if args.report: args.report.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
    print(json.dumps({k:report[k] for k in ("status","counts","elapsedSeconds")}),flush=True)
    return int(not ok)


if __name__=="__main__":
    sys.exit(main())
