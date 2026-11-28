"""W5 release gates: clean reproducibility, strict launch, provenance, and linker boundaries."""
import argparse
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from time import perf_counter

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from w1.testdata import publish
from w5 import elf
from w5.driver import build
from w5.publish import locations
from w5.support import Fault, LD_ARGS, MAX_BYTES, attest, bounded, parse, sha, wire
from w5.verification import verify_build
from w5.tests.elf_cases import byte_corruptions, partition_corruptions

EX=ROOT/"w5/examples"
CLI=[sys.executable,"-B",str(ROOT/"w5/aura.py")]


def invoke(args,seed=1,exitcode=0):
    proc=subprocess.run([*CLI,*map(str,args)],env={**os.environ,"PYTHONHASHSEED":str(seed)},
                        capture_output=True,timeout=180)
    assert proc.returncode==exitcode,(args,proc.returncode,proc.stderr[:900],proc.stdout[:150])
    return proc.stdout if not proc.stderr else proc.stderr


def reject(expected, work):
    try:
        work()
    except (elf.ElfFault,Fault) as exc:
        assert exc.code==expected,(expected,exc.code,exc.detail)
        return {"diagnostic":exc.code,"detail":exc.detail,"status":getattr(exc,"status","Rejected")}
    raise AssertionError("expected rejection "+expected)


def reproducibility(tmp):
    package=parse(bounded(EX/"F-modules.cj1"))
    a,b=tmp/"normal",tmp/"reversed"
    publish(a,copy.deepcopy(package))
    publish(b,copy.deepcopy(package),reverse=True)
    exe=tmp/"release"/"app"
    src=EX/"F-modules.cj1"
    def sample(source,seed):
        invoke(["build",source,"--output",exe,"--keep-intermediates","--reproducible","--revision",package["revisionID"]],seed)
        directory,manifest=locations(exe)
        m=parse(bounded(manifest))
        return {**{n:sha(bounded(directory/n)) for n in m["intermediates"]},"ELF":sha(bounded(exe)),
                "manifest":sha(bounded(manifest))}
    first=sample(src,5)
    protected=exe.with_name("user-notes.txt")
    protected.write_text("user data",encoding="utf8")
    invoke(["clean",exe.parent])
    assert list(exe.parent.iterdir())==[protected]
    second=sample(a,37)
    assert first==second,"clean rebuild differs"
    other=tmp/"different"/"app"
    exe=other
    third=sample(b,587)
    assert third==first,"publication order or process seed reached generated artifacts"
    m=parse(bounded(locations(exe)[1]))
    proof=verify_build(locations(exe)[1],expected_build_id=m["buildID"],expected_revision=package["revisionID"])
    launch=invoke(["run",exe,"--build-id",m["buildID"]],exitcode=109)
    assert launch==b""
    read=json.loads(invoke(["inspect-elf",exe]))
    assert read["entry"]==0x400000
    revexe=tmp/"reverse-ld"/"app"
    reverse=build(src,revexe,keep_intermediates=True,reverse_objects=True)
    revdir,revm=locations(revexe)
    revhash={**{n:sha(bounded(revdir/n)) for n in reverse["intermediates"]},"ELF":sha(bounded(revexe)),
             "manifest":sha(bounded(revm))}
    assert first.keys()==revhash.keys()
    actual=subprocess.run([revexe],env={},capture_output=True,timeout=10)
    assert (actual.returncode,actual.stdout,actual.stderr)==(109,b"",b"")
    assert reverse["objectOrder"]==list(reversed(m["objectOrder"]))
    return {"tests":["clean directory","removed intermediates","three fresh compiler processes","two store publication orders",
                     "separate output directories","verified run via CLI","actual reversed ld arguments"],
            "seeds":[5,37,587],"allThreeIdentical":first,"buildID":m["buildID"],"verified":proof,
            "reversedLd":{"order":reverse["objectOrder"],"normalOrder":m["objectOrder"],"sameByFile":{n:first[n]==revhash[n] for n in first},
                          "exitCode":actual.returncode,"stdoutHex":"","stderrHex":""}}


def damage(tmp):
    exe=tmp/"negatives"/"program"
    mf=build(EX/"K-memory.cj1",exe,keep_intermediates=True)
    directory,manifest=locations(exe)
    image=bounded(exe)
    objects={n:bounded(directory/n) for n in mf["objectOrder"]}
    results=byte_corruptions(image,objects,mf["entrySymbol"])
    def modify(field,value,diagnostic):
        original=bounded(manifest)
        try:
            row=parse(original)
            row[field]=value
            manifest.write_bytes(wire(row))
            return reject(diagnostic,lambda:verify_build(manifest))
        finally:
            manifest.write_bytes(original)
    results.append({"id":12,"case":"manifest-revision",**modify("revision","sha256:"+"0"*64,"ProvenanceMismatch")})
    results.append({"id":13,"case":"artifact-hash",**modify("artifactHash","sha256:"+"0"*64,"ArtifactHashMismatch")})
    repeated=verify_build(manifest)
    more=partition_corruptions(bounded(directory/"module.o"),{n:v for n,v in objects.items() if n!="start.o"})
    faulted={"wrong-machine-object":reject("ELFMachine",lambda:elf.inspect_object(objects["start.o"][:18]+b"\x03\x00"+objects["start.o"][20:]))}
    def ldcase(names,needle):
        work=tmp/"ld-errors"
        work.mkdir(exist_ok=True)
        for n in ["core0.ld",*objects]:
            (work/n).write_bytes(bounded(directory/n))
        cmd=["ld",*LD_ARGS,*names]
        p=subprocess.run(cmd,cwd=work,capture_output=True,env={**os.environ,"LC_ALL":"C"},timeout=10)
        assert p.returncode and needle in p.stderr,(cmd,p.returncode,p.stderr)
        return {"exit":p.returncode,"stderr":p.stderr.decode().strip()}
    faulted["missing-symbol"]=ldcase(["start.o"],b"undefined reference")
    faulted["duplicate-symbol"]=ldcase([*mf["objectOrder"],"start.o"],b"multiple definition")
    evidence=directory/"sources.json"
    moved=evidence.with_suffix(".hold")
    evidence.rename(moved)
    try:
        faulted["missing-proof"]=reject("MissingEvidence",lambda:verify_build(manifest))
    finally:
        moved.rename(evidence)
    big=tmp/"budget.dat"
    with big.open("wb") as stream:
        stream.truncate(MAX_BYTES+1)
    faulted["resource-limit"]=reject("ResourceLimit",lambda:bounded(big))
    assert len(results)==14 and sorted(r["id"] for r in results)==list(range(1,15))
    return {"cases":sorted(results,key=lambda r:r["id"]),"partition":more,"additional":faulted,"restored":repeated}


def profile(tmp):
    rows={}
    for name in ("A-hello","F-modules","L-external"):
        src=EX/(name+".cj1")
        exe=tmp/"profile"/name
        stats=tmp/(name+".metrics.json")
        invoke(["build",src,"--output",exe,"--keep-intermediates","--metrics",stats])
        m=parse(bounded(locations(exe)[1]))
        measurements=parse(bounded(stats))
        t=perf_counter()
        proof=verify_build(locations(exe)[1])
        measurements["independentRebuildMs"]=(perf_counter()-t)*1000
        t=perf_counter()
        observed=subprocess.run([exe],env={},stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
        measurements.update(launchAndExitMs=(perf_counter()-t)*1000,exitCode=observed.returncode,
                            stdoutBytes=len(observed.stdout),stderrBytes=len(observed.stderr))
        assert proof["buildID"]==m["buildID"]
        rows[name]=measurements
    return rows


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--report",type=Path,default=ROOT/"w5/tests/integration-results.json")
    args=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="w5-gates-") as temp:
        tmp=Path(temp)
        result={"baseline":attest(),"reproducibility":reproducibility(tmp),"damage":damage(tmp),"metrics":profile(tmp)}
    result["status"]="Accepted"
    args.report.write_text(json.dumps(result,indent=2)+"\n",encoding="utf8")
    print("Accepted: clean builds, separate launch, 14 corruptions and 3 resource measurements")


if __name__=="__main__":
    main()
