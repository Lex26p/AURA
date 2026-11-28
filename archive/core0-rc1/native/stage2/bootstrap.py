"""Create the separately identified, capacity-corrected Stage 1 with W5 Stage 0."""
import argparse
from concurrent.futures import ProcessPoolExecutor,as_completed
from functools import partial
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from native.frontend.config import binding
from native.stage2 import profile
from w5 import driver
from w5.publish import atomic
from w5.support import attest,bounded,check,sha,toolchain,wire


def prior_records(previous,compiler,lookup):
    """Verify local Stage 0 module receipts. Entries match only by their exact projected source."""
    caches={}
    seals={}
    for group,folder in (("frontend",previous/"stage0-wide-front"),("semantic",previous/"arena-profile/semantic"),
                         ("backend",previous/"arena-profile/backend")):
        if not (folder/"component.json").is_file():
            continue
        manifest=bounded(folder/"component.json")
        old=json.loads(manifest)
        check(old.get("partial") is False and old["compiler"]==compiler and
              old["source"]==sha(bounded(folder/(group+".cj1"))) and
              old["image"]==sha(bounded(folder/(group+".so"))) and
              old["tables"]==sha(bounded(folder/("tables.json" if group=="frontend" else "literals.json"))),
              "BuildIdentity","prior Stage 0 "+group+" component")
        seals[group]={"receipt":sha(manifest),"source":old["source"],"image":old["image"],"compiler":compiler}
        for row in old["units"]:
            chosen=lookup.get((group,row["source"]))
            if chosen is None:
                continue
            raw,exports,imports=chosen
            key=sha(raw+compiler.encode())[7:]
            objdir=folder/"objects"/key
            sealed=bounded(objdir/"receipt.json")
            check(json.loads(sealed)==row and row["cache"]==key
                  and row["exports"]==exports and row["imports"]==imports
                  and sha(bounded(objdir/"impl.o"))==row["object"],
                  "BuildIdentity","prior W5 module "+row["source"])
            caches[group,row["source"]]=(objdir/"impl.o",row,sha(sealed))
    return caches,seals


def compile_unit(index,unit,out,compiler,cached,origin):
    group,pid,owner,raw,exports,imports=unit
    folder=out/"objects"/f"{index:03d}"
    folder.mkdir(parents=True,exist_ok=True)
    if cached:
        path,prior,receipt=cached
        data=bounded(path)
        check(sha(data)==prior["object"],"BuildIdentity","retained Stage 0 object changed")
        build_id=prior["buildID"]
        ir={}
        producer={"kind":"Stage0.W5VerifiedObject","componentReceipt":origin["receipt"],"receipt":receipt,
                  "qualifiedObject":prior}
    else:
        with TemporaryDirectory(prefix="aura-stage0-self-unit-") as tmp:
            work=Path(tmp)
            src=work/"source.cj1"
            src.write_bytes(raw)
            budget=1_000_000
            with (binding(driver,"compile_result",partial(driver.compile_result,budget=budget)),
                  binding(driver,"build_oir",partial(driver.build_oir,budget=budget)),
                  binding(driver,"build_mir",partial(driver.build_mir,budget=budget))):
                manifest=driver.build(src,work/"hosted",keep_intermediates=True)
            name,=[key for key,unit_owner in manifest["units"].items() if unit_owner==[pid,owner]]
            objname=name+".o"
            data=bounded(work/"hosted.build"/objname)
            check(sha(data)==manifest["objects"][objname],"BuildIdentity","W5 source object")
            build_id=manifest["buildID"]
            ir={key:manifest[key] for key in ("sirHash","oirHash","mirHash","assemblyHash")}
            producer={"kind":"Stage0.W5Build","analysisBudget":budget,
                      "elfValidation":manifest["intermediates"]["elf-validation.json"]}
    row={"unit":index,"component":group,"project":pid,"owner":owner,"source":sha(raw),"sourceBytes":len(raw),
         "object":sha(data),"exports":exports,"imports":imports,"buildID":build_id,"stage0":compiler,
         "intermediates":ir,"producer":producer}
    atomic(folder/"impl.o",data)
    atomic(folder/"receipt.json",wire(row))
    if not cached: print("Compiled",group,index,row["object"],flush=True)
    return row


def prepare(out,previous,jobs):
    start=perf_counter()
    projects,root,providers=profile.load()
    unit_graph=profile.tasks(projects,root)
    keys={(g,sha(raw)):(raw,exports,imports) for g,_,_,raw,exports,imports in unit_graph}
    tools=toolchain()
    seals=attest()
    w5_key=sha(wire([seals,tools,"AURA.W5.SemanticModules/1"]))
    cache,origins=prior_records(previous,w5_key,keys)
    inputs={"generation":0,"compiler":"AURA Python Bootstrap W5","toolchain":tools,
            "bootstrap":seals,"W5":driver.implementation(),"resourceProfile":sha(bounded(profile.SELECTOR)),
            "compilerRevision":root["revisionID"],"qualifiedPriorW5":origins,
            "packager":sha(bounded(Path(__file__)))}
    producer=sha(wire(inputs))
    profile.write_headers(out)
    jobspec=[(i,u,out,producer,cache.get((u[0],sha(u[3]))),origins.get(u[0])) for i,u in enumerate(unit_graph)]
    print("Stage 0",len(jobspec),"units,",len(cache),"verified exact-source W5 objects,",len(jobspec)-len(cache),"fresh",flush=True)
    # Persist verified objects without reserving a compiler process for file copies.
    results=[compile_unit(*job) for job in jobspec if job[-2]]
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        futures=[pool.submit(compile_unit,*job) for job in jobspec if not job[-2]]
        results.extend(f.result() for f in as_completed(futures))
    results.sort(key=lambda item:item["unit"])
    record={"inputs":inputs,"units":results,"compileMs":round((perf_counter()-start)*1000,2)}
    atomic(out/"stage0-build.json",wire(record))
    return record


def publish(out):
    from native.stage2.build import plan
    record=json.loads(bounded(out/"stage0-build.json"))
    projects,root,providers=profile.load()
    result=plan(projects,root,record["inputs"],record["units"],record["compileMs"],providers=providers)
    atomic(out/"objects.json",wire(result))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--stage0-cache",type=Path,default=ROOT/"build/w8.9")
    parser.add_argument("--jobs",type=int,default=3)
    parser.add_argument("--prepare-only",action="store_true")
    parser.add_argument("--publish-only",action="store_true")
    args=parser.parse_args()
    out=args.output.resolve()
    out.mkdir(parents=True,exist_ok=True)
    if not args.publish_only:
        prepare(out,args.stage0_cache.resolve(),args.jobs)
    if not args.prepare_only:
        publish(out)
