"""Focused W8.7 differential, detached validation, timing and public ELF checks."""
import argparse
from contextlib import ExitStack
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter_ns
from unittest.mock import patch

from native_backend_projects import ROOT, projects, c
from native.backend.api import Backend, sha
from native.frontend.api import load
from native.semantic.api import compile_result
from w3 import api as w3
from w3.wire import Problem, oir_hash
from w4 import api as w4, codegen
from w4.wire import mir_hash
from w4.tests import programs


def pin(source):
    front=load(source,mode="native")
    return compile_result(front,mode="native")


def controls():
    ctx=ExitStack()
    for name in ("w3.api.build","w3.graph.build_function","w3.dependencies.decorate",
                 "w4.api.build","w4.api.allocate","w4.layout.allocate",
                 "w4.select_x64.select_function","w4.codegen.emit"):
        ctx.enter_context(patch(name,side_effect=AssertionError("Bootstrap producer called: "+name)))
    return ctx


def lowering(source,impl):
    sir=pin(source)
    o=w3.build(sir)
    m=w4.build(o)
    assembly=codegen.emit(m)
    with Backend(implementation_dir=impl) as b, controls():
        no=b.oir(sir)
        nm=b.mir(no)
        text=b.assembly(nm)
    equal={"oir":o.export_result()==no.export_result(),"mir":m.export_result()==nm.export_result(),
           "assembly":text==assembly}
    assert all(equal.values()),(source.name,equal)
    return {"image":b.stats["image"],"revision":sir.revision,"sirHash":sir.sir_hash,
            "oirHash":no.oir_hash,"mirHash":nm.mir_hash,"assembly":sha(text.encode()),"equal":equal}


def mutations(source,impl):
    sir=pin(source)
    o=w3.build(sir)
    m=w4.build(o)
    rows=[]
    with Backend(implementation_dir=impl) as b, controls():
        for stage,origin,model,hashfn in (("oir",sir,o.model(),oir_hash),("mir",o,m.model(),mir_hash)):
            def check(name,candidate,status):
                verdict=b.validate(stage,origin,candidate)
                assert verdict["status"]==status,(stage,name,verdict)
                rows.append({"stage":stage,"case":name,"status":status,"diagnostic":verdict.get("diagnostic")})
            check("unaltered",model,"Accepted")
            for name in ("root","origin","duplicate","local"):
                mutated=deepcopy(model)
                fn=mutated["functions"][0]
                block=fn["blocks"][0]
                if name=="root":
                    mutated["root"]="sha256:"+"0"*64
                elif name=="duplicate":
                    fn["blocks"].append(deepcopy(block))
                elif stage=="oir":
                    node=block["operations"][0]
                    if name=="origin":
                        node["origin"]["node"]="forged"
                    else:
                        node["dependencies"]["data"]=["op:absent"]
                elif name=="origin":
                    block["instructions"][0]["origin"]={"node":"forged"}
                else:
                    fn["plan"]["frameBytes"]+=1
                mutated[stage+"Hash"]=hashfn(mutated)
                check(name,mutated,"Rejected")
    exhausted={}
    with Backend(implementation_dir=impl,budget=1) as limited, controls():
        for name,action,origin in (("oir",limited.oir,sir),("mir",limited.mir,o)):
            try:
                action(origin)
            except Problem as problem:
                assert problem.code=="ResourceLimit",problem.report()
                exhausted[name]=problem.report()["status"]
            else:
                raise AssertionError("partial artifact published after budget exhaustion: "+name)
    return {"image":b.stats["image"],"checks":rows,"exhaustedBudget":exhausted}


def measurement(source,mode,impl):
    sir=pin(source)
    stats={}
    def time(key,action,*args,**kw):
        start=perf_counter_ns()
        val=action(*args,**kw)
        stats[key]=stats.get(key,0)+perf_counter_ns()-start
        return val
    start=perf_counter_ns()
    if mode=="bootstrap":
        o=time("oirInclusiveNs",w3.build,sir)
        allocate=w4.allocate
        with patch.object(w4,"allocate",lambda *args,**kw:time("allocationNs",allocate,*args,**kw)):
            m=time("mirInclusiveNs",w4.build,o)
        text=time("assemblyInclusiveNs",codegen.emit,m)
    else:
        with Backend(implementation_dir=impl,stats=stats) as backend:
            o=time("oirInclusiveNs",backend.oir,sir)
            m=time("mirInclusiveNs",backend.mir,o)
            text=time("assemblyInclusiveNs",backend.assembly,m)
    stats["totalNs"]=perf_counter_ns()-start
    stats["peakRSSKiB"]=int(next(l.split()[1] for l in Path("/proc/self/status").read_text().splitlines()
                                 if l.startswith("VmHWM:")))
    return {**stats,"source":sir.sir_hash,"assembly":sha(text.encode())}


def public(case,source,out):
    args=["sh",str(ROOT/"aura-core0"),"build",str(source),"--frontend","native","--semantic","native",
          "--backend","compare" if case=="F-modules" else "native","--output",str(out)]
    proc=subprocess.run(args,capture_output=True,timeout=300)
    if proc.returncode:
        raise AssertionError((case,proc.returncode,proc.stdout.decode(),proc.stderr.decode()))
    r=json.loads(proc.stdout)
    assert r["status"]=="Accepted" and all(v=="Accepted" for v in r["stages"].values()),r
    assert r["observed"]["exitCode"]=={"F-modules":109,"chain":71,"traversal":22}[case]
    c=r["backendProvider"].get("comparison")
    if case=="F-modules":
        assert c and c["artifactsEqual"] and c["observedEqual"],r
    return {k:r[k] for k in ("status","validationID","buildID","artifactHash","stages","observed","backendProvider")}


def compare_executables(folder,sources):
    from w5.driver import build
    from w6.harness import run
    rows={}
    for name in ("chain","traversal"):
        source=sources[name]
        candidate=folder/("elf-"+name)
        # These are prior real Bootstrap products if present on this checkout.
        retained=(ROOT/"build/w8.6/integration/three-modules/bootstrap" if name=="chain"
                  else ROOT/"build/w8.7/controls/traversal-ref")
        if not retained.is_file():
            retained=folder/("bootstrap-"+name)
            build(source,retained,keep_intermediates=True)
        def observe(path):
            artifact=path.read_bytes()
            info=json.loads(Path(str(path)+".manifest.json").read_bytes())
            assert sha(artifact)==info["artifactHash"]
            assert info["revision"]==json.loads(source.read_bytes())["revisionID"]
            stages=Path(str(path)+".build")
            products={k:sha((stages/("module."+k)).read_bytes()) for k in ("sir","oir","mir","s")}
            objects={k:sha((stages/k).read_bytes()) for k in info["objects"]}
            assert objects==info["objects"]
            actual=run(artifact,mode="packets")
            assert actual["signal"] is None
            return {"revision":info["revision"],"elf":sha(artifact),"files":products,
                    "objects":objects,"exit":actual["exitCode"],"stdoutHex":actual["stdout"].hex(),
                    "stderrHex":actual["stderr"].hex()}
        left=observe(retained)
        right=observe(candidate)
        assert left==right,(name,left,right)
        rows[name]={"equal":True,"bootstrap":left,"native":right}
    return rows


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--component",type=Path)
    p.add_argument("--only",choices=("functional","detached","performance","public","executables"))
    p.add_argument("--measure",choices=("bootstrap","native"))
    args=p.parse_args()
    out=args.output.resolve()
    sources=projects(out/"inputs")
    if args.measure:
        print(json.dumps(measurement(sources["F-modules"],args.measure,args.component)))
        return
    if args.only in (None,"functional"):
        cases=dict(sources)
        for name,pack in (("pressure",programs.pressure()),("numeric",programs.arithmetic()),
                          ("arguments",programs.arguments()),("record",programs.records())):
            path=out/"inputs"/(name+".cj1")
            path.write_bytes(c.cj1.encode(pack))
            cases[name]=path
        rows={k:lowering(v,args.component) for k,v in cases.items()}
        (out/"functional.json").write_bytes(c.cj1.wire(rows))
    if args.only in (None,"detached"):
        (out/"detached.json").write_bytes(c.cj1.wire(mutations(sources["F-modules"],args.component)))
    if args.only in (None,"performance"):
        rows={}
        for mode in ("native","bootstrap"):
            cmd=[sys.executable,"-B",__file__,"--measure",mode,"--output",str(out)]
            if args.component: cmd+=["--component",str(args.component)]
            rows[mode]=json.loads(subprocess.check_output(cmd,timeout=90))
        assert rows["native"]["assembly"]==rows["bootstrap"]["assembly"]
        (out/"performance.json").write_bytes(c.cj1.wire(rows))
    if args.only in (None,"public"):
        for name,source in sources.items():
            report=public(name,source,out/("elf-"+name))
            (out/(name+"-execution.json")).write_bytes(c.cj1.wire(report))
    if args.only in (None,"executables"):
        (out/"executables.json").write_bytes(c.cj1.wire(compare_executables(out,sources)))
    print(args.only or "all","Accepted")


if __name__=="__main__":
    main()
