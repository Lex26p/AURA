"""Probe the expanded Stage 0 DOM tools on exact compiler-unit projections."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack
import json
import multiprocessing
from pathlib import Path
import resource
import sys
from tempfile import TemporaryDirectory
from time import monotonic

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from native.stage1 import dom_profile
from native.stage1.build import tasks
from native.stage1.project import load
from w5.inputs import open_project
from w5.support import sha


PHASES=("frontend","semantic","oir","mir","backend")


def measure(request, progress, directory):
    from native.backend.api import Backend
    from native.semantic.api import Session
    from native.semantic import abi
    index,raw,receipt,tools,budget,semantic_only=request
    reference=json.loads(receipt.read_bytes())
    assert reference["source"]==sha(raw)
    status={"unit":index,"component":reference["component"],"source":reference["source"],"sourceBytes":len(raw),
            "workBudget":budget,"inputFrontend":"W1 independently supplies a validated structural handoff"}
    def arena_counters(session):
        mem=session.arena.mem
        return {"handles":mem[abi.NEXT],"poolWords":mem[abi.POOL]-dom_profile.PBASE,
                "remainingTicks":mem[abi.BUDGET],"fault":mem[abi.FAULT]}
    start=monotonic()
    current=None
    snapshots={}
    stage="frontend"
    try:
        with dom_profile.transport():
            base=Path(directory)
            src=base/"unit.cj1"
            src.write_bytes(raw)
            front=open_project(src,base)
            with ExitStack() as sessions:
                semantic=sessions.enter_context(Session(budget,tools/"semantic"))
                stage="semantic"
                progress.value=PHASES.index(stage)
                current=semantic
                sir=semantic.result(front)
                snapshots[stage]=arena_counters(current)
                hashes={"sirHash":sir.sir_hash}
                if not semantic_only:
                    backend=sessions.enter_context(Backend(budget=budget,implementation_dir=tools/"backend"))
                    stage="oir"
                    progress.value=PHASES.index(stage)
                    current=backend
                    oir=backend.oir(sir)
                    snapshots[stage]=arena_counters(current)
                    stage="mir"
                    progress.value=PHASES.index(stage)
                    mir=backend.mir(oir)
                    snapshots[stage]=arena_counters(current)
                    stage="backend"
                    progress.value=PHASES.index(stage)
                    asm=backend.assembly(mir)
                    snapshots[stage]=arena_counters(current)
                    hashes.update(oirHash=oir.oir_hash,mirHash=mir.mir_hash,assemblyHash=sha(asm.encode()))
            assert all(reference["intermediates"][k]==v for k,v in hashes.items()), (hashes,reference["intermediates"])
            status.update(status="Accepted",hashes=hashes)
    except Exception as e:
        if current is not None:
            snapshots[stage]=arena_counters(current)
        status.update(status="Unknown",stage=stage,error=e.report() if hasattr(e,"report") else repr(e))
    status["lastArenaAtEachStage"]=snapshots
    status.update(peakKiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,seconds=round(monotonic()-start,4))
    return status


def run_and_report(sender, request, progress, directory):
    try:
        sender.send(measure(request,progress,directory))
    finally:
        sender.close()


def bounded(job):
    request,seconds=job
    # The supervisor keeps ownership of scratch files if its bounded child is killed.
    with TemporaryDirectory(prefix="aura-dom-proof-") as directory:
        return monitor(request,seconds,directory)


def monitor(request,seconds,directory):
    context=multiprocessing.get_context("fork")
    progress=context.RawValue("i",0)
    reader,writer=context.Pipe(duplex=False)
    child=context.Process(target=run_and_report,args=(writer,request,progress,directory))
    child.start()
    writer.close()
    start=monotonic()
    try:
        if reader.poll(seconds):
            try:
                return reader.recv()
            except EOFError:
                rule="native producer process exited without evidence"
                code="ProducerExit"
        else:
            rule="native producer wall deadline"
            code="ResourceLimit"
        return {"status":"Unknown","unit":request[0],"source":sha(request[1]),"sourceBytes":len(request[1]),
                "stage":PHASES[progress.value],"seconds":round(monotonic()-start,4),
                "error":{"code":code,"rule":rule,"limitSeconds":seconds}}
    finally:
        reader.close()
        if child.is_alive():
            child.kill()
        child.join()
        child.close()


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--tools",type=Path,required=True)
    p.add_argument("--build",type=Path,required=True)
    p.add_argument("--unit",type=int,action="append",required=True)
    p.add_argument("--budget",type=int,default=10_000_000)
    p.add_argument("--timeout",type=int,default=180)
    p.add_argument("--semantic-only",action="store_true")
    p.add_argument("--jobs",type=int,default=1)
    p.add_argument("--evidence",type=Path,required=True)
    options=p.parse_args()
    projects,root,_=load()
    units=tasks(projects,root)
    receipts={}
    for path in (options.build/"objects").glob("*/receipt.json"):
        row=json.loads(path.read_bytes())
        receipts[row["unit"]]=path
    requests=[(i,units[i][3],receipts[i],options.tools.resolve(),options.budget,options.semantic_only) for i in options.unit]
    with ProcessPoolExecutor(max_workers=options.jobs) as pool:
        rows=list(pool.map(bounded,((r,options.timeout) for r in requests)))
    evidence={"status":"Accepted" if all(r["status"]=="Accepted" for r in rows) else "Unknown",
              "phases":["semantic"] if options.semantic_only else list(PHASES[1:]),
              "arenaWords":dom_profile.WORDS,"handleLimit":dom_profile.HANDLES,
              "inputPlanes":dom_profile.INPUT,"poolWords":dom_profile.PLIMIT-dom_profile.PBASE,"units":rows}
    options.evidence.parent.mkdir(parents=True,exist_ok=True)
    options.evidence.write_text(json.dumps(evidence,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(evidence))
    raise SystemExit(0 if evidence["status"]=="Accepted" else 2)
