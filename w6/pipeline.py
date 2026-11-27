"""Owner-selected source, independent offline stage checks, then bounded execution."""
from datetime import datetime, timezone
from pathlib import Path
import os
import resource
from time import perf_counter
from . import evidence
from .common import BASE, ROOT, Issue, Snapshot, need, parse, sha, wire
from .provenance import NAME, bind_manifest, check_claims, profile, trust, versions

STAGES = ("frontend","sir","oir","mir","assembly","object","elf","execution")


def external_source(m):
    for folder in (ROOT/"w5/examples",):
        for p in folder.glob("*.cj1"):
            if parse(Snapshot().read(p)).get("revisionID") == m["revision"]:
                return p
    raise Issue("SourceAuthorityRequired", "supply --source with the independently selected CJ1", "Unknown")


def locate(path):
    p = Path(path).absolute()
    if p.name.endswith(".manifest.json"):
        return p
    if p.parent.name.endswith(".build"):
        return p.parent.with_name(p.parent.name[:-6]+".manifest.json")
    return p.with_name(p.name+".manifest.json")


def difference(wanted, got, layer):
    for key in wanted:
        if got.get(key) != wanted[key]:
            a, b = wanted[key], got.get(key)
            index = None
            if isinstance(a,list) and isinstance(b,list):
                index = next((i for i,(x,y) in enumerate(zip(a,b)) if x!=y), min(len(a),len(b)))
            raise Issue("BehaviorMismatch", {"stage":layer, "field":key, "index":index,
                                            "expected":a if index is None else a[index:index+1],
                                            "observed":b if index is None else b[index:index+1]})


def execute(pkg, files, image):
    from .harness import run
    from .oracle import observe, observe_sir, observe_oir
    oracle = observe(pkg)
    entry = pkg["project"]["entry"]
    semantic = observe_sir(parse(files["module.sir"]), (entry["module"],entry["def"]))
    difference(oracle, semantic, "source→SIR")
    interpreted = observe_oir(parse(files["module.oir"]), (entry["module"],entry["def"]))
    difference(oracle, interpreted, "source→OIR")
    got = run(image, mode="packets")
    wanted = {k:oracle[k] for k in ("exitCode","stdoutHex","stderrHex","packetsHex")}
    observed = {"exitCode":got["exitCode"],"stdoutHex":got["stdout"].hex(),"stderrHex":got["stderr"].hex(),
                "packetsHex":[x.hex() for x in got["packets"]]}
    difference(wanted, observed, "OIR→native")
    need(got["signal"] is None, "UnexpectedSignal", got["signal"])
    return {"oracle":oracle,"native":observed,"elapsedNativeMs":got["elapsedMs"], "peakNativeKiB":got["peakKiB"],
            "sourceSIRTraceHash":sha(wire(semantic)), "sourceOIRTraceHash":sha(wire(interpreted)), "signal":got["signal"]}


def validate(manifest_path, *, source=None, stage="execution", store=None, fresh=False, baseline=None):
    snap = Snapshot()
    start = perf_counter()
    steps = {}
    stage_now = "snapshot"
    body = {"format":"AURA.Validation/1","scope":stage,"status":"Unknown","target":"linux-x64/1",
            "revision":None,"artifactHash":None,"criteriaVersion":"AURA.W6.Criteria/1",
            "date":datetime.now(timezone.utc).isoformat(),"stages":steps,"diagnostics":[],
            "counterexample":None,"unchecked":["general correctness for arbitrary inputs","execution on other hardware"]}
    try:
        need(stage in STAGES,"UnknownStage",stage)
        selected=Path(manifest_path).absolute()
        manifest_path = locate(selected)
        manifest_raw=snap.read(manifest_path, 8 << 20)
        m=parse(manifest_raw)
        body["manifestHash"]=sha(manifest_raw)
        exe = manifest_path.with_name(manifest_path.name[:-14])
        folder = exe.with_name(exe.name+".build")
        body.update(revision=m["revision"], buildID=m["buildID"],project=m["project"], root=m["root"])
        source_path = Path(source) if source is not None else external_source(m)
        raw = snap.read(source_path)
        pkg = parse(raw)
        need(wire(pkg)==raw, "SourceCJ1", source_path.name)
        need(pkg["revisionID"]==m["revision"],"SelectedRevision", {"expected":pkg["revisionID"],"observed":m["revision"]})
        names = m["intermediates"]
        need(isinstance(names,dict) and len(names)<=4096 and all(NAME.fullmatch(n) for n in names), "IntermediateName","invalid artifact list")
        level = STAGES.index(stage)
        wanted = {"sources.json",*("module."+s for s in ("sir","oir","mir")[:level])}
        if level>=4:
            wanted = {n for n in names if n.endswith((".s",".sir",".oir",".mir"))} | {"sources.json"}
        if level>=5:
            wanted.update(n for n in names if n.endswith(".o"))
        if level>=6:
            wanted=set(names)
        files = {n:snap.read(folder/n) for n in sorted(wanted)}
        if selected.parent.name.endswith(".build"):
            expected={"frontend":(".json",),"sir":(".sir",),"oir":(".oir",),"mir":(".mir",),
                      "assembly":(".s",),"object":(".o",),"elf":(),"execution":()}[stage]
            need(selected.name in files and selected.suffix in expected and
                 (stage!="frontend" or selected.name=="sources.json") and
                 (stage!="assembly" or selected.name=="module.s"),"WrongStageInput",selected.name)
            need(snap.read(selected)==files[selected.name],"SnapshotChanged",selected.name)
        image = snap.read(exe) if level>=6 else b""
        if image:
            body["artifactHash"]=sha(image)
        packages = parse(files["sources.json"])
        need(isinstance(packages,list) and sum(x==pkg for x in packages)==1,"SourceMismatch",source_path.name)
        need(wire(packages)==files["sources.json"], "SnapshotCJ1", "sources.json")
        for n,v in files.items():
            need(sha(v)==names.get(n),"IntermediateIdentity",n)
        identity = versions()
        for tool in m["tools"].values():
            cmd=tool.get("command")
            installed=identity["installedBuildTools"].get(cmd) if cmd else identity["python"]
            if installed is not None:
                need(installed == tool["sha256"],"ToolIdentity",cmd or "python")
        body.update({k:identity[k] for k in ("criteriaVersion","validatorVersion","oracleVersion")})
        body["provenance"] = identity
        body["selectedSourceHash"] = sha(raw)
        baseline = trust() if baseline is None else baseline
        bind_manifest(m, snap, baseline)
        body["inputKey"] = sha(wire([stage,body["manifestHash"],sha(raw),sha(image),{n:sha(v) for n,v in files.items()},identity,baseline]))[7:]
        if not fresh:
            cached=evidence.reuse(store,body["inputKey"])
            if cached:
                snap.confirm()
                return cached
        if level>=6:
            body["buildProvenance"]=profile(m,files,image,snap,baseline)
        from . import ir
        for i,s in enumerate(STAGES[:level+1]):
            stage_now=s
            t=perf_counter()
            if i<4:
                result=ir.check(s, packages, files, m)
            elif i<7:
                from .machine import check
                result=check(s,m,files,image)
                if s=="elf":
                    check_claims(m,files,image)
            else:
                if len(packages)!=1:
                    raise Issue("OracleClosure","multi-package execution oracle", "Unknown")
                result=execute(pkg,files,image)
            if isinstance(result,dict) and result.get("status","Accepted")!="Accepted":
                raise Issue("StageVerdict",result,result["status"])
            steps[s]={"status":"Accepted","ms":round((perf_counter()-t)*1000,3),"evidence":result}
        snap.confirm()
        need(versions()==identity,"ValidatorChanged","validator changed during session")
        body["status"]="Accepted"
    except (Issue, OSError, ValueError, TypeError, KeyError, IndexError, StopIteration, AttributeError,
            MemoryError, RecursionError, RuntimeError, AssertionError) as exc:
        if isinstance(exc,Issue):
            code,detail,status=exc.code,exc.detail,exc.status
        elif isinstance(exc,(MemoryError,RecursionError,OSError)):
            code,detail,status="ResourceOrIO",str(exc),"Unknown"
        elif isinstance(exc,(RuntimeError,AssertionError)):
            code,detail,status="ValidatorInconclusive",str(exc),"Unknown"
        else:
            code,detail,status="MalformedEvidence",str(exc),"Rejected"
        diag={"stage":stage_now,"code":code,"detail":detail}
        body["status"]=status
        steps[stage_now]={"status":status}
        body["diagnostics"]=[diag]
        if status=="Rejected":
            body["counterexample"]={"firstDivergence":diag,"revision":body["revision"],"artifactHash":body["artifactHash"],
                                     "selectedSourceHash":body.get("selectedSourceHash")}
    body["checked"]=list(s for s in steps if steps[s]["status"]=="Accepted")
    body["unchecked"]+=list(s for s in STAGES if s not in body["checked"])
    body["elapsedMs"]=round((perf_counter()-start)*1000,3)
    body["peakValidatorKiB"]=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return evidence.save(body,store)

