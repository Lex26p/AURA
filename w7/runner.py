"""Public Core0 qualification. W6 checks the retained byte chain before any native run."""
from pathlib import Path
from time import perf_counter
from w6.common import ROOT, Issue, Snapshot, need, parse, sha, wire
from w6.evidence import publish
from w6.harness import run
from w6.pipeline import difference, validate as static_validate
from w6.provenance import trust
from w5.driver import build
from w5.support import Fault

HERE=Path(__file__).resolve().parent
PROFILE="AURA.Core0.RC1/1"
LIMITS={"sourceBytes":16<<20,"modules":128,"functions":1024,"blocks":8192,"operations":65536,
        "elfBytes":64<<20,"frameBytes":1048576,"stackPathBytes":8388608,
        "compilerSeconds":180,"compilerMemoryBytes":1<<30,"nativeSeconds":5,"dynamicSteps":50000}


def limit(key, actual, limits=LIMITS):
    if actual>limits[key]:
        raise Issue("ResourceLimit",{"resource":key,"actual":actual,"limit":limits[key]},"Unknown")


def admission(packages,limits=LIMITS):
    modules=[m for p in packages for m in p["modules"]]
    functions=[f for m in modules for f in m["definitions"] if f["kind"]=="function"]
    blocks=[b for f in functions for b in f["body"]["blocks"]]
    counts=dict(modules=len(modules),functions=len(functions),blocks=len(blocks),operations=sum(1+len(b["operations"]) for b in blocks))
    for key,val in counts.items():
        limit(key,val,limits)
    return counts


def identity():
    return {name:sha((HERE/name).read_bytes()) for name in ("runner.py","oracle.py")}


def finish(body,output):
    result={**body,"validationID":sha(b"aura:w7:validation:1\0"+wire(body))}
    publish(Path(str(output)+".w7.json"),result)
    return result


def validate(source,output,*,baseline=None,expected=None):
    from .oracle import observe_layers
    from w6.oracle import OutsideProfile
    source,output=Path(source),Path(output)
    snap=Snapshot()
    start=perf_counter()
    components=identity()
    r={"format":"AURA.Core0.Validation/1","profile":PROFILE,"status":"Unknown","stages":{},"components":components,
       "diagnostics":[],"limits":LIMITS}
    try:
        raw=snap.read(source)
        limit("sourceBytes",len(raw))
        r["selectedSourceHash"]=sha(raw)
        manifest_path=Path(str(output)+".manifest.json")
        manifest_bytes=snap.read(manifest_path)
        manifest=parse(manifest_bytes)
        r.update({k:manifest[k] for k in ("project","revision","root","buildID","artifactHash")})
        r["manifestHash"]=sha(manifest_bytes)
        # Attach the *complete* W6 verdict, including its provenance, inputs and scoped obligations.
        prior=static_validate(manifest_path,source=source,stage="elf",fresh=True,baseline=baseline)
        r["w6"]=prior
        r["stages"].update({k:v["status"] for k,v in prior["stages"].items()})
        if prior["status"]!="Accepted":
            raise Issue("W6Admission",prior["diagnostics"],prior["status"])
        need(r["manifestHash"]==prior["manifestHash"] and r["selectedSourceHash"]==prior["selectedSourceHash"],
             "SnapshotChanged","selected inputs differ from W6")
        folder=Path(str(output)+".build")
        values={}
        for name in ("sources.json","module.sir","module.oir"):
            data=snap.read(folder/name)
            need(sha(data)==manifest["intermediates"][name],"SnapshotChanged",name)
            values[name]=parse(data)
        packages=values["sources.json"]
        r["counts"]=admission(packages)
        image=snap.read(output)
        limit("elfBytes",len(image))
        need(sha(image)==prior["artifactHash"]==manifest["artifactHash"],"SnapshotChanged","ELF")
        models=observe_layers(packages,values["module.sir"],values["module.oir"],manifest["revision"],budget=LIMITS["dynamicSteps"])
        source_obs,sir_obs,oir_obs=models
        difference(source_obs,sir_obs,"Canonical→SIR")
        difference(source_obs,oir_obs,"SIR→OIR")
        keys=("exitCode","stdoutHex","stderrHex","packetsHex")
        want={k:source_obs[k] for k in keys}
        if expected is not None:
            if isinstance(expected,int):
                expected={"exitCode":expected}
            difference(expected,want,"external oracle→source")
        r["expected"]=want
        actual=run(image,mode="packets",timeout=LIMITS["nativeSeconds"])
        got={"exitCode":actual["exitCode"],"stdoutHex":actual["stdout"].hex(),"stderrHex":actual["stderr"].hex(),
             "packetsHex":[p.hex() for p in actual["packets"]]}
        r.update(observed=got,traceHashes=[sha(wire(obs)) for obs in models],firstFailure=source_obs["firstFailure"],
                 nativeMs=actual["elapsedMs"],peakNativeKiB=actual["peakKiB"])
        difference(want,got,"OIR→ELF")
        need(actual["signal"] is None,"NativeSignal",actual["signal"])
        snap.confirm()
        need(identity()==components,"ValidatorChanged","W7")
        r["stages"]["execution"]="Accepted"
        r["status"]="Accepted"
    except (Issue,OutsideProfile,OSError,MemoryError,RecursionError,ValueError,TypeError,KeyError,IndexError,AttributeError) as e:
        r["status"]=getattr(e,"status","Unknown")
        r["diagnostics"].append({"code":getattr(e,"code",type(e).__name__),"detail":getattr(e,"detail",str(e))})
    r["elapsedMs"]=round((perf_counter()-start)*1000,3)
    return finish(r,output)


def qualify(source,output,*,store=None,expected=None,baseline=None):
    source,output=Path(source),Path(output)
    try:
        raw=Snapshot().read(source)
        limit("sourceBytes",len(raw))
        p=parse(raw)
        # W1 owns malformed inputs; pre-count only complete canonical packages.
        if isinstance(p,dict) and isinstance(p.get("modules"),list):
            admission([p])
        build(source,output,revision=p.get("revisionID"),store=store,keep_intermediates=True)
    except (Issue,Fault,ValueError,OSError,TypeError,KeyError,AttributeError,MemoryError,RecursionError) as e:
        return finish({"format":"AURA.Core0.Validation/1","profile":PROFILE,"status":getattr(e,"status","Unknown"),
                       "stages":{"build":getattr(e,"status","Unknown")},"diagnostics":[{"code":getattr(e,"code",type(e).__name__),
                       "detail":getattr(e,"detail",str(e))}]},output)
    return validate(source,output,expected=expected,baseline=baseline)

