"""Two W8.6 public compiler runs and their Bootstrap controls; single-project phase timings."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter_ns
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from native.frontend.api import load
from native.semantic import api
from w1.wire import cj1
from w7.mod_inputs import chain


def digest(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()


def measure(mode,source):
    from w2 import semantic, memory, effects, flow
    front=load(source,mode="native")
    stats={}
    def elapsed(key,fn):
        def wrapped(*args,**kwargs):
            start=perf_counter_ns()
            try:
                return fn(*args,**kwargs)
            finally:
                stats[key]=stats.get(key,0)+perf_counter_ns()-start
        return wrapped
    if mode=="native":
        forbidden=AssertionError("native called the Python semantic implementation")
        with ExitStack() as scope:
            for obj,name in ((semantic,"compile_result"),(semantic,"Types"),(memory,"analyze"),
                             (effects,"describe"),(flow,"analyze")):
                scope.enter_context(patch.object(obj,name,side_effect=forbidden))
            result=api.compile_result(front,mode="native",stats=stats)
        identity=result.sir_hash
    else:
        with ExitStack() as scope:
            for obj,name,key in ((semantic.Types,"__init__","typeNs"),(semantic.Types,"function","typeNs"),
                                 (flow,"analyze","typeNs"),(effects,"callee_first","effectsNs"),
                                 (memory,"analyze","memoryNs"),(effects,"describe","effectsNs")):
                scope.enter_context(patch.object(obj,name,elapsed(key,getattr(obj,name))))
            start=perf_counter_ns()
            value=semantic._candidate(front)
            total=perf_counter_ns()-start
        stats["builderNs"]=total-sum(stats.values())
        identity=value["sirHash"]
    hwm=next(line for line in Path("/proc/self/status").read_text().splitlines() if line.startswith("VmHWM:"))
    _,peak,units=hwm.split()
    assert units=="kB"
    return {**stats,"sirHash":identity,"maxRSSKiB":int(peak),"memorySource":"/proc/self/status VmHWM"}


def retained(source,output):
    """Bind an earlier W7 observation to its input, manifest and actual on-disk intermediates."""
    from w6.common import wire
    report=json.loads(Path(str(output)+".w7.json").read_bytes())
    stamp=report.pop("validationID")
    assert stamp==digest(b"aura:w7:validation:1\0"+wire(report))
    assert report["status"]=="Accepted" and report["stages"]["execution"]=="Accepted",report
    assert all(status=="Accepted" for status in report["stages"].values())
    assert report["selectedSourceHash"]==digest(source.read_bytes())
    manifest_raw=Path(str(output)+".manifest.json").read_bytes()
    assert digest(manifest_raw)==report["manifestHash"]
    manifest=json.loads(manifest_raw)
    elf_hash=digest(output.read_bytes())
    assert elf_hash==report["artifactHash"]==manifest["artifactHash"]
    stages=Path(str(output)+".build")
    hashes={s:digest((stages/("module."+s)).read_bytes()) for s in ("sir","oir","mir")}
    assert all(val==manifest["intermediates"]["module."+s] for s,val in hashes.items())
    return {"validationID":stamp,"stages":report["stages"],"observed":report["observed"],
            "elfHash":elf_hash,"stagesSHA256":hashes}


def public_build(mode,source,output):
    cmd=["sh",str(ROOT/"aura-core0"),"build",str(source),"--output",str(output)]
    if mode=="native":
        cmd+=["--frontend","native","--semantic","native"]
    proc=subprocess.run(cmd,capture_output=True,timeout=180)
    if proc.returncode:
        raise AssertionError((cmd,proc.returncode,proc.stdout.decode(),proc.stderr.decode()))
    report=json.loads(proc.stdout)
    evidence=retained(source,output)
    assert report["status"]=="Accepted" and report["validationID"]==evidence["validationID"]
    if mode=="native":
        evidence["semanticImage"]=report["semanticProvider"]["image"]
    return evidence


def same_products(result):
    for key in ("observed","elfHash","stagesSHA256"):
        assert result["native"][key]==result["bootstrap"][key],(key,result)


def execute_w5(source,output,front,sir,anchor):
    from w5 import driver
    from w6.harness import run
    def pinned(handle):
        assert handle is front
        return sir
    with patch.object(driver,"open_project",return_value=front), patch.object(driver,"compile_result",pinned):
        manifest=driver.build(source,output,keep_intermediates=True,revision=front.revision)
    image=output.read_bytes()
    assert digest(image)==manifest["artifactHash"]==anchor["elfHash"]
    hashes={s:manifest["intermediates"]["module."+s] for s in ("sir","oir","mir")}
    assert hashes==anchor["stagesSHA256"]
    actual=run(image,mode="packets")
    observed={"exitCode":actual["exitCode"],"stdoutHex":actual["stdout"].hex(),"stderrHex":actual["stderr"].hex(),
              "packetsHex":[data.hex() for data in actual["packets"]]}
    assert actual["signal"] is None and observed==anchor["observed"]
    return {"buildID":manifest["buildID"],"elfHash":manifest["artifactHash"],"stagesSHA256":hashes,"observed":observed}


def recheck(target,source,second,reuse_final_f):
    """One public W7 F run and a W5 ELF execution from the second project's newly computed SIR."""
    previous=json.loads((target/"integration.json").read_bytes())
    assert "incremental" not in previous,"a recheck needs the original two-project integration report"
    out={}
    for project,path in (("F-modules",source),("three-modules",second)):
        out[project]={}
        for mode in ("bootstrap","native"):
            existing=retained(path,target/project/mode)
            saved=previous[project][mode]
            assert all(saved[k]==v for k,v in existing.items()),(project,mode,"changed anchor")
            if mode=="native":
                # Older public receipts did not include the compiler-provider digest.
                # A later measurement in the same file can observe a new registration.
                existing["semanticImage"]=saved.get("semanticImage")
            out[project][mode]=existing
        same_products(out[project])
    f_output=target/"F-modules"/"native-recheck"
    if reuse_final_f:
        result=retained(source,f_output)
        f_stats={}
        f_sir=api.compile_result(load(source,mode="native"),mode="native",stats=f_stats)
        assert f_sir.export_result()==(Path(str(f_output)+".build")/"module.sir").read_bytes()
        result.update(semanticImage=f_stats["image"],semanticImageBasis="fresh byte-equal native SIR on retained W7 input")
        f_run="retained-final-public-W7-and-fresh-native-SIR"
    else:
        result=public_build("native",source,f_output)
        f_run="new-public-native-W7"
    out["F-modules"]["native"]=result
    same_products(out["F-modules"])
    front=load(second,mode="native")
    stats={}
    fresh=api.compile_result(front,mode="native",stats=stats)
    new_image=stats["image"]
    assert out["F-modules"]["native"]["semanticImage"]==new_image
    anchor=(target/"three-modules"/"native.build"/"module.sir").read_bytes()
    assert fresh.export_result()==anchor
    earlier=out["three-modules"]["native"]
    executed=execute_w5(second,target/"three-modules"/"native-recheck",front,fresh,earlier)
    out["incremental"]={"finalImage":new_image,"F-modules":f_run,
                        "three-modules":{"finalSemanticImage":new_image,"revision":front.revision,"root":front.root,
                                         "sirHash":fresh.sir_hash,"artifactSHA256":digest(anchor),"byteEqual":True,
                                         "downstreamExecution":"new-W5-and-ELF","finalExecution":executed,
                                         "previousW7SemanticImage":earlier["semanticImage"],
                                         "previousW7ValidationID":earlier["validationID"]}}
    return out


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path)
    p.add_argument("--measure",choices=("native","bootstrap"))
    p.add_argument("--source",type=Path,default=ROOT/"w5/examples/F-modules.cj1")
    p.add_argument("--recheck",action="store_true",help="Check a new registered image against a prior --output run")
    p.add_argument("--reuse-final-f",action="store_true",
                   help="Verify an existing final F/native-recheck W7 receipt and match fresh final SIR to its bytes")
    options=p.parse_args()
    if options.measure:
        print(json.dumps(measure(options.measure,options.source)))
        return
    if options.reuse_final_f and not options.recheck:
        p.error("--reuse-final-f requires --recheck")
    target=options.output.resolve()
    target.mkdir(exist_ok=True,parents=True)
    second=target/"three-modules.cj1"
    if options.recheck:
        assert second.read_bytes()==cj1.encode(chain(3)[1])
        evidence=recheck(target,options.source.resolve(),second,options.reuse_final_f)
    else:
        second.write_bytes(cj1.encode(chain(3)[1]))
        evidence={}
        for name,source in (("F-modules",options.source.resolve()),("three-modules",second)):
            folder=target/name
            folder.mkdir(exist_ok=True)
            evidence[name]={mode:public_build(mode,source,folder/mode) for mode in ("bootstrap","native")}
            same_products(evidence[name])
    stats={}
    for mode in ("bootstrap","native"):
        proc=subprocess.run([sys.executable,"-B",__file__,"--measure",mode,"--source",str(options.source)],
                            check=True,timeout=90,capture_output=True)
        stats[mode]=json.loads(proc.stdout)
    assert stats["native"]["sirHash"]==stats["bootstrap"]["sirHash"]
    assert stats["native"]["image"]==evidence["F-modules"]["native"]["semanticImage"]
    front=load(options.source,mode="native")
    info={}
    baseline=api.compile_result(front,mode="compare",stats=info)
    assert info["comparison"]["match"],info
    from w1.wire import Failure
    from w2.artifact import SemanticResult
    changed=baseline.model()
    changed["functions"][0]["stack"]["pathBytes"]+=1
    shadow=SemanticResult(front.revision,front.root,baseline.sir_hash,cj1.wire(changed))
    mismatch={}
    with patch.object(api.Session,"result",return_value=shadow):
        delivered=api.compile_result(front,mode="compare",stats=mismatch)
    assert not mismatch["comparison"]["match"] and delivered.export_result()==baseline.export_result()
    try:
        api.compile_result(front,mode="native",budget=1)
    except Failure as limit:
        assert limit.item["code"]=="ResourceLimit",limit.item
    else:
        raise AssertionError("native returned SIR after its work allowance expired")
    evidence.update(measurements=stats,comparison=info["comparison"],differentCandidateDetected=True,
                    exhaustedBudget="ResourceLimit")
    filename="integration-recheck.json" if options.recheck else "integration.json"
    (target/filename).write_bytes(cj1.wire(evidence))
    print(json.dumps(evidence))


if __name__=="__main__":
    main()
