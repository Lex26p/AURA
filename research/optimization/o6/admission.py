"""Compare the actual candidate admission of Q8 Validate and Patch, apart from R16 replay."""
import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
from functools import wraps
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from unittest.mock import patch


def pin(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()


def observe(root, store, request, action):
    sys.path.insert(0,str(root/"native/core1-compiler"))
    import ai_cli
    import ai_incremental
    import ai_index
    import ai_patch
    import ai_query
    import consistency_semantic
    from publication import canonical

    intervals=defaultdict(list)
    counts=Counter()
    identities={}
    dimensions={}
    diff_pins=[]
    def model_id(value):
        return pin(canonical(value))

    def admitted(args,_,result):
        plan,cache,stats=result
        identities.update(source=cache["source"],plan=model_id(plan),seal=cache["seal"],
                          stats=model_id(stats),environment=cache["environment"],context=cache["context"],
                          entries=model_id(cache["entries"]),baseCache=args[1].receipt["cacheSeal"])
        dimensions.update(analyzed=stats["analyzed"],reused=stats["reused"],invalidated=stats["invalidated"],
                          types=len(plan["types"]),specializations=len(plan["specializations"]),
                          functions=len(plan["functions"]),operations=sum(len(f["operations"]) for f in plan["functions"]),
                          workerProfile=bool(plan.get("executionModel")),foreignProfile=bool(plan.get("machineModel")),
                          planBytes=len(canonical(plan)),cacheBytes=len(canonical(cache)),statsBytes=len(canonical(stats)))

    def indexed(args,kwargs,result):
        label="loweredIndex" if kwargs.get("lowering") else "admissionIndex"
        identities[label]=model_id(result)
        dimensions[label]={"nodes":len(result["nodes"]),"edges":len(result["edges"])}
        if label=="loweredIndex":
            # Compare all nodes, edge order, IDs and semantics after removing
            # only the provenance spans contributed by backend lowering.
            semantic=json.loads(canonical(result))
            spans=[b.pop("assemblyLines") for n in semantic["nodes"].values()
                   for b in n.get("origin",[]) if "assemblyLines" in b]
            assert model_id(semantic)==identities["admissionIndex"] and spans
            dimensions[label]["originBindingsWithSpans"]=len(spans)

    def difference(args,kwargs,result):
        diff_pins.append(model_id(result))

    def attached(owner,key,label,after=None):
        real=getattr(owner,key)
        @wraps(real)
        def measured(*args,**kwargs):
            begin=perf_counter_ns()
            result=real(*args,**kwargs)
            intervals[label].append(perf_counter_ns()-begin)
            if after:
                after(args,kwargs,result)
            return result
        stack.enter_context(patch.object(owner,key,measured))

    req=json.loads(request.read_bytes())
    base=req["baseRevision"]
    req.update(action=action.capitalize(),reason="Apply a handling unit to each received record")
    # These wrappers are local to the interface process. The independent R16
    # subprocesses use their real entry points and inherit no Python hooks.
    with ExitStack() as stack:
        for owner,key,label,after in (
            (ai_cli,"admit","admit",admitted),
            (ai_incremental,"analyze","analyze",None),
            (ai_incremental,"native","producer",None),
            (ai_incremental,"environment","admissionEnvironment",None),
            (ai_incremental,"check_cache","authenticateCache",None),
            (ai_incremental.CachedAnalysis,"__init__","declareAndLayout",None),
            (ai_incremental.CachedAnalysis,"run","runSemantic",None),
            (consistency_semantic,"complete","completeEffectsAbi",None),
            (ai_index,"build","index",indexed),
            (ai_patch,"apply_patch","apply",None),
            (ai_patch,"check_contracts","checkContracts",None),
            (ai_query,"diff","diff",difference),
            (ai_cli,"publish","publishRevision",None)):
            attached(owner,key,label,after)
        for method in ("instance","layout","dependency_pin"):
            real=getattr(ai_incremental.CachedAnalysis,method)
            def counted(*args,_real=real,_key=method,**kwargs):
                counts[_key]+=1
                return _real(*args,**kwargs)
            stack.enter_context(patch.object(ai_incremental.CachedAnalysis,method,counted))
        current=ai_cli.head(store)
        assert current==base
        rid,result=ai_cli.dispatch(store,req,action)
        assert result["published"]==(action=="patch") and (rid==base)==(action=="validate")
        assert rid==ai_cli.head(store)
    assert len(set(diff_pins))==1
    return {"action":action,"from":base,"to":rid,"identities":identities,"dimensions":dimensions,
            "calls":dict(counts),"inclusiveNs":dict(intervals),
            "diffPins":diff_pins,"incremental":result.get("incremental"),
            "buildID":result.get("buildID"),"elf":result.get("artifactHash")}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--worker",nargs=4)
    options=parser.parse_args()
    if options.worker:
        root,store,req,action=options.worker
        print(json.dumps(observe(Path(root),Path(store),Path(req),action),sort_keys=True))
        return
    root=Path(__file__).resolve().parents[3]
    if options.seed:
        seed=options.seed
    else:
        from q8_fixture import prepare, SEED
        prepare()
        seed=SEED
    output=options.output or root/"evidence/optimization/o6-admission.json"
    observations=[]
    with TemporaryDirectory(prefix="aura-o6-admission-") as directory:
        work=Path(directory)
        # R16 pins repository Python modules. The driver must live outside
        # that namespace when it acts as the top-level interface process.
        runner=work/"admission.py"
        shutil.copyfile(__file__,runner)
        store=work/"workspace"
        shutil.copytree(seed/"workspace",store,symlinks=True)
        for action in ("validate","patch"):
            result=subprocess.run([sys.executable,"-B",runner,"--worker",root,store,seed/"change.json",action],
                                  timeout=600,capture_output=True,text=True)
            assert result.returncode==0 and not result.stderr,(action,result.stderr)
            observation=json.loads(result.stdout)
            observations.append(observation)
            print(action,observation["inclusiveNs"],flush=True)
        validate,applied=observations
        for key,value in validate["identities"].items():
            assert value==applied["identities"][key],key
        assert validate["calls"]==applied["calls"]
        assert validate["dimensions"]["functions"]==6
        assert set(validate["dimensions"]["analyzed"])=={"combine","main","sumValues"}
        assert set(validate["dimensions"]["reused"])=={"decode","groupRecords","encode"}
        program=store/"current/program"
        assert pin(program.read_bytes())==applied["elf"]
        execution=subprocess.run([program],input=struct.pack("<8Q",3,(1<<64)-1,2,5,1,7,2,3),
                                 check=True,capture_output=True,timeout=10)
        assert execution.stdout==struct.pack("<6Q",0,2,1,8,2,10) and not execution.stderr
    report={"format":"AURA.O6.Admission/1","base":validate["from"],"driverHash":pin(Path(__file__).read_bytes()),
            "requestHash":pin((seed/"change.json").read_bytes()),"observations":observations,
            "scope":"Inclusive wall ns, interface process only. Nested subcalls overlap. Standalone R16 runs uninstrumented."}
    output.write_text(json.dumps(report,ensure_ascii=False,sort_keys=True,separators=(",",":"))+"\n")
    print("Confirmed identical Validate/Patch semantic inputs, products and instance work",applied["elf"])


if __name__=="__main__":
    main()
