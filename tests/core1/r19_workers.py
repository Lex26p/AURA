"""Qualify numbered square jobs against independent results and real Linux thread traces."""
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_package import canonical
from r16_suite import EVIDENCE, ROOT, cli, load, sha
from r19_products import archive

SOURCE=ROOT/"examples/process-scheduler/squares-project.cj1"
OUT=ROOT/"build/core1/r19/q4"


def qualify(image,workers,values,work):
    words=[workers,*values]
    trace=work/f"trace-{workers}"
    with trace.open("wb") as sink:
        result=subprocess.run([image],input=struct.pack("<9Q",*words),capture_output=True,timeout=30,
                              pass_fds=(sink.fileno(),),env={**os.environ,"AURA_WORKER_TRACE_FD":str(sink.fileno())})
    actual=[n for n, in struct.iter_unpack("<Q",result.stdout)]
    expected=[1,9,0,*[v*v for v in values],3,7,0,9,0,0]
    assert result.returncode==0 and actual==expected and not result.stderr,(actual,expected,result.returncode,result.stderr)
    rows=list(struct.iter_unpack("<5Q",trace.read_bytes()))
    calls={}
    for slot,phase,tid,wall,cpu in rows:
        calls.setdefault(slot,[]).append((phase,tid,wall,cpu))
    assert set(calls)==set(range(8)),rows
    for before,after in calls.values():
        assert before[0]==1 and after[0]==2 and before[1]==after[1] and before[2]<=after[2] and before[3]<=after[3]
    tids={entries[0][1] for entries in calls.values()}
    assert len(tids)==workers,len(tids)
    return {"input":words,"expected":expected,"output":actual,"workerCount":workers,"kernelTIDs":sorted(tids),
            "slotTrace":[{"slot":slot,"tid":pair[0][1],"beginNs":pair[0][2],"endNs":pair[1][2],
                          "threadCpuNs":pair[1][3]-pair[0][3]} for slot,pair in sorted(calls.items())],
            "exit":0,"squares":actual[3:11],"overflowStatus":actual[0],"retainedOwner":actual[1],
            "joinStatus":actual[2],"waitingState":actual[11],"canceledState":actual[12],"live":actual[13],
            "released":actual[14],"channelClose":actual[15],"channelFinish":actual[16]}


def main():
    OUT.mkdir(parents=True,exist_ok=True)
    image=OUT/"program"
    built=cli("build",SOURCE,"--output",image)
    verified=cli("verify",image,"--source",SOURCE,"--build-id",built["buildID"])
    project=load(SOURCE)
    sources={p.name:sha(p) for p in [SOURCE,*[SOURCE.parent/m["source"] for m in project["modules"]]]}
    with TemporaryDirectory() as temp:
        work=Path(temp)
        runs=[qualify(image,n,list(range(1,9)),work) for n in (1,4)]
        runs.append(qualify(image,3,[2,3,5,7,11,13,17,19],work))
        model={**project,"modules":[load(SOURCE.parent/m["source"]) for m in project["modules"]]}
        worker=next(fn for m in model["modules"] for fn in m["functions"] if fn["id"]=="squareWorker")
        worker["body"].insert(0,["write",0])
        src=work/"invalid.cj1"
        src.write_bytes(canonical(model))
        dest=work/"worker"
        p=subprocess.run(["sh",ROOT/"aura","build",src,"--output",dest],capture_output=True,timeout=150)
        diagnostic=json.loads(p.stdout)["diagnostics"][0]
        assert p.returncode==1 and diagnostic["code"]=="WorkerAffinity" and not dest.exists(),diagnostic
    receipt={"format":"AURA.Core1.SquareWorkers/1","status":"Accepted","source":str(SOURCE.relative_to(ROOT)),
             "sources":sources,"sourceHash":load(Path(built["manifest"]))["sourceHash"],"profile":project["project"]["requires"],
             "runs":runs,"negative":diagnostic,"elf":sha(image),"buildID":built["buildID"],
             "verified":verified,"test":sha(Path(__file__)),"archive":archive("q4",SOURCE,image)}
    (EVIDENCE/"r19-workers.json").write_bytes(canonical(receipt)+b"\n")
    print("Accepted Q4 square results, kernel TIDs, waiting task cancellation, join, and affine channel lifecycle")


if __name__=="__main__":
    main()
