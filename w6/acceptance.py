"""Rerun frozen W5 programs under W6. All expected external inputs belong to the observer."""
from pathlib import Path
from time import perf_counter
from .common import ROOT,BASE,need,parse,sha,wire
from .evidence import publish
from .pipeline import validate
from .provenance import trust,versions
from .harness import run
from .oracle import observe,observe_oir,observe_sir


def observations(exe,pkg):
    image=exe.read_bytes()
    root=exe.with_name(exe.name+".build")
    entry=pkg["project"]["entry"]
    entry=(entry["module"],entry["def"])
    tests=[("short",[4096]),("closed",[-1]),("broken-ignore",[-1]),("broken-default",None)]
    rows={}
    for mode,results in tests:
        actual=run(image,mode=mode)
        if results is None:
            wanted=[None,"","",13]
        else:
            oracle=observe(pkg,responses=results)
            for interp,ext in ((observe_oir,"oir"),(observe_sir,"sir")):
                need(oracle==interp(parse((root/("module."+ext)).read_bytes()),entry,responses=results),"EnvironmentTrace",mode)
            wanted=[oracle["exitCode"],oracle["stdoutHex"],oracle["stderrHex"],None]
        got=[actual["exitCode"],actual["stdout"].hex(),actual["stderr"].hex(),actual["signal"]]
        need(wanted==got,"EnvironmentResult",mode)
        rows[mode]={"suppliedSyscallReturns":results,"expected":wanted,"actual":got,"elapsedMs":actual["elapsedMs"]}
    return rows


def main():
    t=perf_counter()
    baseline=trust()
    t1=perf_counter()
    store=BASE/"results/evidence"
    rows={}
    for src in sorted((ROOT/"w5/examples").glob("[A-L]-*.cj1")):
        exe=ROOT/"w5/artifacts/programs"/src.stem/src.stem
        report=validate(exe,source=src,store=store,baseline=baseline,fresh=True)
        row={k:report.get(k) for k in ("validationID","status","revision","artifactHash","checked","diagnostics",
                                       "elapsedMs","peakValidatorKiB","inputKey","validatorVersion")}
        row["stagesMs"]={s:v.get("ms") for s,v in report["stages"].items()}
        if report["status"]=="Accepted":
            run_evidence=report["stages"]["execution"]["evidence"]
            observation=run_evidence["native"]
            row.update(exitCode=observation["exitCode"],stdoutSHA256=sha(bytes.fromhex(observation["stdoutHex"])),
                       stderrHex=observation["stderrHex"],effects=len(observation["packetsHex"]),
                       peakNativeKiB=run_evidence["peakNativeKiB"],firstError=run_evidence["oracle"]["firstFailure"])
            if src.stem=="L-external":
                row["external"]=observations(exe,parse(src.read_bytes()))
        print(src.stem,row["status"],row["diagnostics"],flush=True)
        rows[src.stem]=row
    need(len(rows)==12,"CorpusCount","W5")
    actuals=[]
    for src in sorted((BASE/"corpus").glob("g[0-9][0-9].cj1")):
        exe=BASE/"artifacts/generated"/src.stem/"program"
        r=validate(exe,source=src,store=store,baseline=baseline,fresh=True)
        pkg=parse(src.read_bytes())
        defs=[d for m in pkg["modules"] for d in m["definitions"] if d["kind"]=="function"]
        blocks=[b for d in defs for b in d["body"]["blocks"]]
        row={"name":src.stem,"functions":len(defs),"blocks":len(blocks),"nodes":sum(1+len(b["operations"]) for b in blocks),
             **{k:r.get(k) for k in ("status","validationID","elapsedMs","peakValidatorKiB","diagnostics","validatorVersion")},
             "stagesMs":{s:v.get("ms") for s,v in r["stages"].items()}}
        if r["status"]=="Accepted":
            oir=parse((exe.parent/"program.build/module.oir").read_bytes())
            row["dependencies"]=sum(len(v) for f in oir["functions"] for b in f["blocks"] for n in [*b["operations"],b["terminator"]]
                                    for v in n["dependencies"].values() if isinstance(v,list))
        actuals.append(row)
        print(src.stem,row["status"],row["diagnostics"],flush=True)
    src=ROOT/"w5/examples/F-modules.cj1"
    measured=perf_counter()
    cached=validate(ROOT/"w5/artifacts/programs/F-modules/F-modules",source=src,store=store,baseline=baseline)
    cache={"wallMs":(perf_counter()-measured)*1000,"sameValidationID":cached["validationID"]==rows["F-modules"]["validationID"]}
    end_baseline=trust()
    need(baseline==end_baseline,"BaselineMismatch","campaign")
    result={"status":"Accepted" if all(r["status"]=="Accepted" for r in [*rows.values(),*actuals]) and len(actuals)>=20 and cache["sameValidationID"] else "Rejected",
            "version":versions(),"baseline":baseline,"baselineWallMs":(t1-t)*1000,"w5":rows,"generated":actuals,
            "cache":cache,"wallMs":(perf_counter()-t)*1000}
    publish(BASE/"results/campaign.json",result)
    print(result["status"],len(actuals),cache,flush=True)
    return result


if __name__=="__main__":
    raise SystemExit(0 if main()["status"]=="Accepted" else 1)

