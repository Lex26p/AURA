"""Build the compiler's canonical source closure using the installed Stage 0 and W5."""
import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from contextlib import ExitStack
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from native.frontend.config import binding
from native.semantic.build import make_module, partition
from native.stage1.project import HERE, SOURCES, PORTS, graph, header, load, unit_symbol
from w1.wire import Failure, cj1
from w3.wire import Problem
from w4.isa import function_symbol
from w5 import driver
from w5.support import Fault, attest, toolchain, sha, wire


def tasks(projects, root):
    units = []
    for group, (raw,p) in projects.items():
        pid = p["project"]["id"]
        if group == "integer":
            units.append((group,pid,"token",raw,["parse","Result"],[]))
            continue
        definitions = p["modules"][0]["definitions"]
        funcs = {f["id"]:f for f in definitions}
        deps = graph(definitions)
        for _,rows in partition({group:definitions}):
            projected, imported = make_module(rows,funcs,pid)
            exports = [f["id"] for f in rows]
            if sorted(set().union(*(deps[n] for n in exports))-set(exports)) != imported:
                raise ValueError(("unit loses a call edge",group,exports))
            units.append((group,pid,"impl",projected,exports,imported))
    module, = root["modules"]
    rows = deepcopy(module["definitions"])
    declarations = {f["id"]:f for f in rows}
    edges = {e["id"]:e for e in module["imports"]}
    for row in rows:
        for block in row["body"]["blocks"]:
            for op in block["operations"]:
                if op["op"]!="call" or "binding" not in op["args"][0]:
                    continue
                binding_id = op["args"][0]["binding"]
                edge = edges[binding_id]
                component, _ = binding_id.split(".",1)
                pname = edge["expected"]["def"]
                original = projects[component][1]
                target = next(f for m in original["modules"] for f in m["definitions"] if f["id"]==pname)
                declarations[binding_id] = {**target,"id":binding_id}
                op["args"][0] = {"local":binding_id}
    for _,unit in partition({"compiler":rows}):
        projected, imported = make_module(unit,declarations,root["project"]["id"])
        units.append(("compiler",root["project"]["id"],"impl",projected,[f["id"] for f in unit],imported))
    return units


def native_or_bootstrap(stage, native, bootstrap, producers):
    """Native Stage 0 is preferred. Only an explicit resource refusal selects Bootstrap."""
    def action(*args):
        try:
            result = native(*args)
        except (Failure,Problem,Fault) as exc:
            detail = exc.report()["diagnostic"]
            if detail["code"] not in ("ResourceLimit","ResourceLimitExceeded"):
                raise
            producers[stage] = {"implementation":"bootstrap","nativeDiagnostic":detail}
            return bootstrap(*args)
        producers[stage] = {"implementation":"native"}
        return result
    return action


def build_unit(job):
    from native.backend.api import Backend
    from native.frontend.api import load as native_load
    from native.semantic.api import Session
    from w2 import semantic
    from w3 import api as w3
    from w4 import api as w4
    group,pid,owner,raw,exports,imports,index,out,compiler = job
    folder = out/"objects"/f"{index:03d}"
    folder.mkdir(parents=True,exist_ok=True)
    receipt, obj = folder/"receipt.json",folder/"impl.o"
    key = sha(raw)
    if receipt.exists() and obj.exists():
        previous = json.loads(receipt.read_bytes())
        if (previous["source"]==key and previous["object"]==sha(obj.read_bytes())
                and previous["stage0"]==compiler and previous["exports"]==exports):
            return previous
    begin = perf_counter()
    producers = {}
    try:
        with TemporaryDirectory(prefix="aura-stage0-") as scratch, ExitStack() as stack:
            tmp = Path(scratch)
            project = tmp/"unit.cj1"
            project.write_bytes(raw)
            backend = stack.enter_context(Backend())
            session = stack.enter_context(Session())
            original = driver.open_project
            def front(path,work,revision,store):
                return native_load(path,mode="native",revision=revision,store=store)
            workers = (
                ("open_project","frontend",front,original),
                ("compile_result","semantic",session.result,lambda x:semantic.compile_result(x,budget=1_000_000)),
                ("build_oir","oir",backend.oir,lambda x:w3.build(x,budget=1_000_000)),
                ("build_mir","mir",backend.mir,lambda x:w4.build(x,budget=1_000_000)),
                ("assembly","backend",backend.assembly,driver.assembly))
            for attr,name,operation,ref in workers:
                stack.enter_context(binding(driver,attr,native_or_bootstrap(name,operation,ref,producers)))
            m = driver.build(project,tmp/"hosted",keep_intermediates=True)
            unit, = [name for name,identity in m["units"].items() if identity == [pid,owner]]
            data = (tmp/"hosted.build"/(unit+".o")).read_bytes()
            if sha(data)!=m["objects"][unit+".o"]:
                raise ValueError("W5 object pin")
            result = {"component":group,"source":key,"sourceBytes":len(raw),"project":pid,
                      "stage0":compiler,"object":sha(data),"unit":index,"buildID":m["buildID"],
                      "exports":exports,"imports":imports,"stages":producers,
                      "intermediates":{k:m[k] for k in ("sirHash","oirHash","mirHash","assemblyHash")},
                      "elapsedMs":round(1000*(perf_counter()-begin),2),
                      "peakKiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
            obj.write_bytes(data)
            receipt.write_bytes(wire(result))
            print("Built",index,group,len(exports),flush=True)
            return result
    except Exception as exc:
        diag = exc.report() if hasattr(exc,"report") else {"code":type(exc).__name__,"detail":str(exc)}
        print("FAILED",index,group,exports[0],str(diag)[:1000],flush=True)
        failure = {"source":key,"unit":index,"exports":exports,"stages":producers,"diagnostic":diag}
        (folder/"failure.json").write_bytes(wire(failure))
        raise ValueError((index,group,exports[0],diag)) from None


def compile_all(out,jobs,repin=False):
    started = perf_counter()
    projects,root,providers = load(repin)
    from w1.frontend import Structure, bind_bodies
    bind_bodies(Structure({p["revisionID"]:p for p in [root,*providers.values()]}))
    out.mkdir(parents=True,exist_ok=True)
    (out/"symbols.h").write_bytes(header(projects,root))
    units = tasks(projects,root)
    from native.driver.toolchain import component_versions
    inputs = {"bootstrap":attest(),"toolchain":toolchain(),"components":component_versions(),
              "W5":driver.implementation(),"sourceBuilder":sha((HERE/"build.py").read_bytes()),
              "projectLoader":sha((HERE/"project.py").read_bytes())}
    compiler = sha(wire(inputs))
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(build_unit,(*unit,i,out,compiler)) for i,unit in enumerate(units)]
        result = [f.result() for f in as_completed(futures)]
    result.sort(key=lambda row:row["unit"])
    plan={"project":root["project"]["id"],"revision":root["revisionID"],"root":root["revision"]["root"],
          "compilerID":root["project"]["id"],"stage0BuildID":compiler,"stage0Inputs":inputs,
          "components":{n:{"source":SOURCES[n].relative_to(ROOT).as_posix(),"sourceHash":sha(raw),
                           "sourceRevision":p["revisionID"],"root":p["revision"]["root"],
                           "providerRevision":providers[n]["revisionID"],"project":p["project"]["id"],
                           "moduleIDs":[m["id"] for m in p["modules"]],
                           "viewModuleIDs":[m["id"] for m in providers[n]["modules"]]}
                        for n,(raw,p) in projects.items()},
          "moduleIDs":[[q["project"]["id"],m["id"]] for q in [root,*providers.values()] for m in q["modules"]],
          "units":result,"compileMs":round(1000*(perf_counter()-started),2)}
    (out/"objects.json").write_bytes(wire(plan))
    return plan


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--jobs",type=int,default=6)
    parser.add_argument("--pin",action="store_true",help="publish updated immutable Mod/1 source selection")
    args=parser.parse_args()
    compile_all(args.output.resolve(),args.jobs,args.pin)
