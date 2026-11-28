"""Separate compiler processes. Compare all retained bytes and retain observed identities."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from time import perf_counter
from .common import BASE, ROOT, Issue, need, parse, sha
from .evidence import publish
from .harness import run


def invoke(argv, seed, cwd):
    env={"PATH":os.defpath,"LC_ALL":"C","PYTHONHASHSEED":str(seed),"PYTHONPATH":str(ROOT),"PYTHONDONTWRITEBYTECODE":"1"}
    p=subprocess.run([sys.executable,"-B",*map(str,argv)],env=env,cwd=cwd,capture_output=True,timeout=180)
    if p.returncode:
        raise Issue("RebuildFailed",p.stderr[-3000:].decode(),"Unknown")
    return p.stdout.decode()


def materialize(path, source, seed, *, reverse=False, publish_reverse=False):
    from w1.testdata import publish as publish_project
    path.mkdir(exist_ok=True)
    store=path/"source"
    publish_project(store,parse(source),reverse=publish_reverse)
    output=path/"program"
    begin=perf_counter()
    if reverse:
        script="import os,sys; from w5.driver import build; print(os.getpid()); build(sys.argv[1],sys.argv[2],keep_intermediates=True,reverse_objects=True)"
        invoke(["-c",script,store,output],seed,path)
    else:
        invoke([ROOT/"w5/aura.py","build",store,"--output",output,"--keep-intermediates"],seed,path)
    manifest=parse((path/"program.manifest.json").read_bytes())
    evidence={p.name:sha(p.read_bytes()) for p in sorted((path/"program.build").iterdir()) if p.name!=".aura-w5"}
    evidence.update(ELF=sha(output.read_bytes()),manifest=sha((path/"program.manifest.json").read_bytes()),CJ1=sha(source))
    return {"hashes":evidence,"seed":seed,"revision":manifest["revision"],"buildID":manifest["buildID"],
            "objectOrder":manifest["objectOrder"],"actualPublicationOrder":[p.name for p in (store/"objects").iterdir()],
            "wallMs":round((perf_counter()-begin)*1000,3)}


def check(project, out=None):
    source=Path(project).read_bytes()
    pkg=parse(source)
    from .oracle import observe
    expected=observe(pkg)
    with tempfile.TemporaryDirectory(prefix="aura-w6-rebuild-") as name:
        d=Path(name)
        ordinary=materialize(d/"one",source,0)
        changed=materialize(d/"unrelated-二",source,7331,publish_reverse=True)
        reopened=Path(project).read_bytes()
        need(reopened==source,"SnapshotChanged","selected project")
        invoke([ROOT/"w5/aura.py","clean",d/"one/program.build"],70,d)
        clean_absent=not any((d/"one").glob("program*"))
        need(clean_absent,"PartialClean","before third build")
        rebuilt=materialize(d/"one",reopened,42,publish_reverse=True)
        for case in (changed,rebuilt):
            need(case["hashes"]==ordinary["hashes"],"Nonreproducible",{k:[v,case["hashes"].get(k)] for k,v in ordinary["hashes"].items() if case["hashes"].get(k)!=v})
        reversed_run=materialize(d/"reverse",source,42,reverse=True)
        need(reversed_run["objectOrder"]==ordinary["objectOrder"][::-1],"ObjectOrder","manifest")
        different=[k for k,v in ordinary["hashes"].items() if reversed_run["hashes"][k]!=v]
        need("ELF" in different and reversed_run["buildID"]!=ordinary["buildID"],"BuildIdentity","ld object order")
        observed=[]
        from .machine import check as machine
        for place in ("one","reverse"):
            folder=d/place
            m=parse((folder/"program.manifest.json").read_bytes())
            image=(folder/"program").read_bytes()
            files={n:(folder/"program.build"/n).read_bytes() for n in m["intermediates"]}
            for stage in ("assembly","object","elf"):
                machine(stage,m,files,image)
            actual=run(image)
            row=[actual["exitCode"],actual["stdout"].hex(),actual["stderr"].hex(),actual["signal"]]
            need(row==[expected["exitCode"],expected["stdoutHex"],expected["stderrHex"],None],"ReversedBehavior",row)
            observed.append(row)
        result={"status":"Accepted","project":pkg["project"]["id"],"profile":"one Ubuntu 26.04 installation, Linux x86_64 WSL2",
                "trials":[ordinary,changed,rebuilt],"cleanObserved":clean_absent,"reversedLink":reversed_run,
                "changedWithExplicitLinkOrder":different,"nativeObservations":observed,
                "comparison":"all retained artifact bytes including entire manifest and verification logs",
                "independentOSImages":"Unknown","independentPhysicalMachines":"Unknown"}
    if out:
        publish(out,result)
    return result


if __name__=="__main__":
    print(check(ROOT/"w5/examples/F-modules.cj1",BASE/"results/repro.json")["status"])

