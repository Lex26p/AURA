"""Build and independently qualify the W7 type, memory and effect corpus in Ubuntu."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from time import perf_counter
from w1.wire import cj1, Failure
from w1.frontend import load
from w2.semantic import compile_result
from w6.oracle import observe as old_observe
from w6.provenance import trust
from w7 import memory_cases as mem, types_cases as typ
from w7.oracle import observe
from w7.runner import qualify,validate,identity

HERE=Path(__file__).resolve().parent
SEED=0xA087773
def sha(b):return "sha256:"+hashlib.sha256(b).hexdigest()
def save(path,obj):
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(obj,sort_keys=True,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
def write(path,data):
    path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)

def pos_job(job):
    name,pkg,rc,recipe,baseline,only_verify=job
    src=HERE/"corpus"/(name+".cj1");elf=HERE/"artifacts/corpus"/name/"program"
    serialized=cj1.encode(pkg)
    published=json.loads(serialized)
    write(src,serialized)
    oracle=observe(published)
    if rc is not None and oracle["exitCode"]!=rc:raise AssertionError((name,rc,oracle["exitCode"]))
    expected={k:oracle[k] for k in ("exitCode","stdoutHex","stderrHex","packetsHex")}
    if only_verify and Path(str(elf)+".manifest.json").is_file():
        r=validate(src,elf,baseline=baseline,expected=expected)
    else:
        # Build on the Linux filesystem, then retain the exact independently
        # checked bytes on the shared workspace. Rehash copied artifacts below.
        with tempfile.TemporaryDirectory(prefix="w7-case-") as tmp:
            d=Path(tmp);selected=d/"selected.cj1";selected.write_bytes(serialized)
            out=d/"program";r=qualify(selected,out,baseline=baseline,expected=expected)
            elf.parent.mkdir(parents=True,exist_ok=True)
            for item in d.iterdir():
                dest=elf.parent/item.name
                if item==selected:continue
                if item.is_dir():shutil.copytree(item,dest,dirs_exist_ok=True)
                else:shutil.copy2(item,dest)
    trace={"firstFailure":oracle["firstFailure"],"moves":len(oracle["rights"]["moves"]),"activeAtExit":oracle["rights"]["active"],
           "memoryEvents":[t["kind"] for t in oracle["trace"]],"executedOps":oracle["executedOps"]}
    row={"id":name,"programID":pkg["project"]["id"],"input":str(src.relative_to(HERE)),"sourceHash":sha(serialized),
         "revision":pkg["revisionID"],"root":pkg["revision"]["root"],"seed":recipe.get("seed",SEED),"recipe":recipe,"expected":expected,
         "oracleTrace":trace,"validationID":r["validationID"],"stages":r["stages"],"status":r["status"],"diagnostics":r["diagnostics"]}
    if r["status"]=="Accepted":
        manifest=Path(str(elf)+".manifest.json");folder=Path(str(elf)+".build")
        m=json.loads(manifest.read_bytes());assert sha(elf.read_bytes())==r["artifactHash"]
        for file,h in m["intermediates"].items():
            if sha((folder/file).read_bytes())!=h:raise AssertionError("copied handoff identity: "+file)
        row.update(buildID=r["buildID"],manifest=str(manifest.relative_to(HERE)),artifactHash=r["artifactHash"],
                   observation=r["observed"],report=str(Path(str(elf)+".w7.json").relative_to(HERE)))
    if name in ("memory-nested-read","memory-partial","memory-auto","memory-move-place","memory-error-cleanup"):
        try:old=old_observe(published);row["beforeW7"]={"outcome":"observed","exitCode":old["exitCode"]}
        except Exception as exc:row["beforeW7"]={"outcome":type(exc).__name__,"reason":str(exc)}
    return row

def neg_job(job):
    name,pkg,expected,scenario=job;raw=cj1.encode(pkg);p=HERE/"corpus/negative"/(name+".cj1")
    write(p,raw)
    try:
        with tempfile.TemporaryDirectory() as folder:
            source=Path(folder)/"selected.cj1";source.write_bytes(raw)
            front=load(source,revision=pkg["revisionID"])
            compile_result(front)
        return {"id":name,"status":"Rejected","diagnostic":"UnexpectedAdmission"}
    except Failure as exc:
        d=exc.item
        return {"id":name,"input":str(p.relative_to(HERE)),"sourceHash":sha(raw),"programID":pkg["project"]["id"],
                "seed":SEED,"revision":pkg["revisionID"],"root":pkg["revision"]["root"],"case":scenario,
                "status":"Accepted" if d["code"]==expected else "Rejected","expected":expected,"actual":d,"ELFProduced":False}

def matrix(positives,negatives):
    rows={}
    for name,row in positives.items():
        rec=row["recipe"]
        if rec["family"]!="typed-container":continue
        t=rec["type"]; item=rows.setdefault(t,{"exampleIDs":[],"accepted":True})
        item["exampleIDs"].append(name);item["accepted"] &= row["status"]=="Accepted"
    for t,r in rows.items():
        r["tested"]=["value construction","echo(T) -> T","field in record","fixed array element","stack store/load",
                     "typed CFG payload","canonical bytes","SIR","OIR","MIR","ELF"]
        r["comparison"]=("six unsigned numeric comparisons permitted" if t in ("U8","U32")
                        else "no generic equality or numeric comparison; destructuring/predicate per catalog")
        r["conversion"]=("widen U8 to U32" if t=="U8" else "checked exact U32 to U8" if t=="U32" else "no numeric conversion")
    rows["Ref.read"]={"witnesses":["ref-to-nominal","memory-regions","memory-nested-read","memory-shared"],"reject":[k for k in negatives if k in ("ref-return","ref-in-record","ref-in-array","nominal-ref-parameter")],
                      "contract":"synchronous read reference, shared while live; return and aggregate storage forbidden"}
    rows["Ref.write"]={"witnesses":["ref-frame-transfer","memory-regions","memory-nested-write","memory-loop"],"reject":[k for k in negatives if k in ("ref-return","ref-in-record","ref-in-array","write-ref-copy")],
                      "contract":"exclusive intersecting range; stack-frame slot and move allowed; general copy, return and aggregate storage forbidden"}
    return rows

def main():
    p=argparse.ArgumentParser();p.add_argument("--verify",action="store_true");p.add_argument("--jobs",type=int,default=3)
    args=p.parse_args()
    baseline=trust();before=identity();start=perf_counter();positive={**typ.examples(),**mem.positives()};negative={**typ.type_rejections(),**mem.negatives()}
    output={};rejections={};fail=[]
    with concurrent.futures.ProcessPoolExecutor(max_workers=args.jobs) as pool:
        tasks={pool.submit(pos_job,(name,*row,baseline,args.verify)):("positive",name) for name,row in positive.items()}
        tasks.update({pool.submit(neg_job,(name,*row)):("negative",name) for name,row in negative.items()})
        for future in concurrent.futures.as_completed(tasks):
            group,name=tasks[future]
            try:row=future.result()
            except Exception as e:row={"id":name,"status":"Unknown","exception":repr(e)}
            (output if group=="positive" else rejections)[name]=row
            if row["status"]!="Accepted":
                print(group,name,row.get("diagnostics",row.get("exception",row.get("actual"))),flush=True);fail.append(name)
    counts={"programs":len(output),"positiveAccepted":sum(r["status"]=="Accepted" for r in output.values()),
            "negatives":len(rejections),"negativeAccepted":sum(r["status"]=="Accepted" for r in rejections.values()),
            "memoryEffectNegative":sum(k.startswith("bad-") for k in rejections),"memoryEffectPositive":sum(v.get("recipe",{}).get("family") in ("memory","composition") for v in output.values()),"typedContainerPositive":sum(k.startswith("type-") for k in output)}
    counts["memoryEffectTotal"]=counts["memoryEffectNegative"]+counts["memoryEffectPositive"]
    after=identity()
    if before!=after:fail.append("ValidatorChangedDuringQualification")
    assert trust()==baseline
    report={"status":"Rejected" if fail else "Accepted","failures":fail,"counts":counts,"elapsedSeconds":round(perf_counter()-start,3),
            "components":after,"seedProtocol":"fixed explicit construction plus 12 deterministic seeds in per-program recipes",
            "positive":output,"negative":rejections}
    save(HERE/"results/corpus.json",report)
    if all("recipe" in r for r in output.values()):
        save(HERE/"results/corpus-types.json",matrix(output,rejections))
    print(json.dumps({"status":report["status"],**counts,"failures":fail}),flush=True)
    return int(bool(fail))

if __name__=="__main__":raise SystemExit(main())

