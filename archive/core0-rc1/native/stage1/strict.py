"""Run the same source build with explicitly pinned, larger native Stage 0 producer tools."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack
from functools import partial
import multiprocessing
import os
from pathlib import Path
import signal
import sys
from time import monotonic

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from native.frontend.config import binding
from native.stage1 import build, dom_profile, selection, wide_front
from native.stage1.project import SOURCES
from native.stage1.reserve import base_inputs
from w5.support import bounded, check, parse, sha, wire


W5_UNIT = build.build_unit
BUDGET = 10_000_000
PHASE_SECONDS = 300


def profiles(front,dom,cache=None):
    identities = {}
    for group,folder,layout in (("frontend",front,"profile.json"),("semantic",dom/"semantic","layout.json"),
                                ("backend",dom/"backend","layout.json")):
        meta=bounded(folder/"component.json")
        spec=bounded(folder/layout)
        receipt, plan=parse(meta),parse(spec)
        source=sha(bounded(SOURCES[group]))
        check((plan.get("source") if group=="frontend" else plan.get("input"))==source,
              "ComponentIdentity",group+" profile parent")
        projected = plan.get("derived") if group=="frontend" else plan.get("output")
        check(receipt.get("partial") is False and projected==receipt["source"]
              and receipt["source"]==sha(bounded(folder/(group+".cj1")))
              and receipt["image"]==sha(bounded(folder/(group+".so"))),
              "ComponentIdentity",group+" source / compiled widened tool")
        tables=folder/("tables.json" if group=="frontend" else "literals.json")
        check(receipt["tables"]==sha(bounded(tables)),"ComponentIdentity",group+" literals")
        identities[group]={"receipt":sha(meta),"layout":sha(spec),"source":receipt["source"],"image":receipt["image"],
                           "tables":receipt["tables"],"parent":source}
    helpers = ("native/stage1/strict.py","native/stage1/dom_profile.py","native/stage1/wide_front.py",
               "native/stage1/selection.py","native/stage1/backend_revision.py",
               "native/semantic/build.py","native/semantic/link_check.py","w2/tests/programs.py")
    config={"mode":"strict-native","phaseBudget":BUDGET,"phaseWallSeconds":PHASE_SECONDS,"producers":identities,
            "sourceSelection":sha(bounded(selection.SELECTOR))}
    if cache is not None:
        data=bounded(cache/"corpus.json")
        catalog=parse(data)
        check(isinstance(catalog.get("receipts"),dict) and catalog["receipts"],
              "ComponentIdentity","sealed native frontend admission records")
        config["frontendCorpus"]={"index":sha(data),"tool":catalog["tool"],"records":len(catalog["receipts"])}
        helpers+=("native/stage1/front_cache.py",)
    config["transport"]={n:sha(bounded(ROOT/n)) for n in helpers}
    return config


def require_native(stage,native,reference,producers,*,frontend_proof,notify):
    def execute(*args):
        notify(("stage",stage))
        result=native(*args)
        producers[stage]={"implementation":"native","profile":"stage0-compiler-units"}
        if stage=="frontend" and frontend_proof:
            producers[stage]["admission"]=frontend_proof.copy()
        if stage=="backend":
            notify(("stage","W5 object and ELF validation"))
        return result
    return execute


def compile_unit(job,front,dom,cache,index_hash,notify):
    from native.frontend import api as w1
    from native.semantic import api as w2
    from native.backend import api as backend
    with dom_profile.transport(), ExitStack() as patches:
        proof={}
        def frontend(path,*,mode,revision,store):
            check(mode=="native","BuildIdentity","requested native frontend")
            if cache is None:
                return wide_front.loader(front)(path,revision=revision,store=store)
            from native.stage1.front_cache import load_checked
            check(store is None,"BuildIdentity","cached frontend requires a single pinned unit")
            result,seal=load_checked(cache,front,bounded(path),index_hash)
            check(revision in (None,result.revision),"BuildIdentity","cached unit revision")
            proof.update(seal)
            return result
        patches.enter_context(binding(w1,"load",frontend))
        patches.enter_context(binding(w2,"Session",partial(w2.Session,implementation_dir=dom/"semantic",budget=BUDGET)))
        patches.enter_context(binding(backend,"Backend",partial(backend.Backend,implementation_dir=dom/"backend",budget=BUDGET)))
        patches.enter_context(binding(build,"native_or_bootstrap",partial(require_native,frontend_proof=proof,notify=notify)))
        return W5_UNIT(job)


def isolated(job,front,dom,cache,index_hash,channel):
    os.setsid()
    with channel:
        try:
            result=compile_unit(job,front,dom,cache,index_hash,channel.send)
            channel.send(("result",result))
        except Exception as exc:
            channel.send(("failure",str(exc)))


def strict_unit(job, *, front, dom, cache, index_hash):
    # Python signal handlers cannot interrupt a long ctypes call. A separate
    # process enforces the work boundary on native validators as well as producers.
    context=multiprocessing.get_context("fork")
    receive,send=context.Pipe(duplex=False)
    child=context.Process(target=isolated,args=(job,front,dom,cache,index_hash,send))
    child.start()
    send.close()
    stage="Stage 0 input and tool registration"
    started=monotonic()
    try:
        while receive.poll(PHASE_SECONDS):
            try:
                kind,value=receive.recv()
            except EOFError:
                child.join(timeout=1)
                raise ValueError(("Stage 0 worker exited",job[-3],stage,child.exitcode)) from None
            if kind=="result":
                return value
            if kind=="failure":
                raise ValueError(value)
            check(kind=="stage","BuildIdentity","unit worker message")
            stage,started=value,monotonic()
        failure={"code":"ResourceLimit","stage":stage,"unit":job[-3],"source":sha(job[3]),
                 "elapsedMs":round(1000*(monotonic()-started),2),"deadlineSeconds":PHASE_SECONDS}
        folder=job[-2]/"objects"/f"{job[-3]:03d}"
        folder.mkdir(parents=True,exist_ok=True)
        (folder/"failure.json").write_bytes(wire(failure))
        raise ValueError(failure)
    finally:
        receive.close()
        child.join(timeout=1)
        if child.is_alive():
            # The child makes a fresh session before it executes any external tool.
            try:
                if os.getpgid(child.pid)==child.pid:
                    os.killpg(child.pid,signal.SIGKILL)
                else:
                    child.kill()
            except ProcessLookupError:
                pass
            child.join()
        child.close()


def run(out,jobs,front,dom,probes,cache=None):
    check(jobs>0,"InvalidConfiguration","positive worker count")
    out.mkdir(parents=True,exist_ok=True)
    config=profiles(front,dom,cache)
    produce=partial(strict_unit,front=front,dom=dom,cache=cache,
                    index_hash=config.get("frontendCorpus",{}).get("index"))
    inputs=base_inputs()
    seals={**inputs["bootstrap"],"nativeTools":config}
    if probes:
        projects,root,_=selection.load()
        units=build.tasks(projects,root)
        # A preflight performs the full W5 unit build, so it uses the same producer
        # key and can be reused by the subsequent whole-project run.
        producer=sha(wire({**inputs,"bootstrap":seals}))
        for index in probes:
            check(0<=index<len(units),"InvalidConfiguration","probe unit")
        check(len(set(probes))==len(probes),"InvalidConfiguration","duplicate preflight unit")
        with ProcessPoolExecutor(max_workers=min(jobs,len(probes))) as pool:
            pending=[pool.submit(produce,(*units[index],index,out,producer)) for index in probes]
            return [f.result() for f in pending]
    # W5 keeps its original input and independent object validators. These two
    # bindings select the per-unit producer and add its provenance to Stage0BuildID.
    with (binding(build,"attest",lambda:seals), binding(build,"build_unit",produce),
          binding(build,"load",selection.load)):
        plan=build.compile_all(out,jobs)
    check(profiles(front,dom,cache)==config,"ComponentIdentity","Stage 0 tools changed during the build")
    check(all(len(unit["stages"])==5 and all(s.get("profile")=="stage0-compiler-units" for s in unit["stages"].values())
              for unit in plan["units"]),"BuildIdentity","Stage 0 whole-native producer")
    selection.finish(plan,out)
    return plan


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--frontend",type=Path,required=True)
    parser.add_argument("--dom",type=Path,required=True)
    parser.add_argument("--frontend-cache",type=Path,help="sealed full-corpus W1 results produced by --frontend")
    parser.add_argument("--jobs",type=int,default=2)
    parser.add_argument("--probe",action="append",type=int)
    args=parser.parse_args()
    run(args.output.resolve(),args.jobs,args.frontend.resolve(),args.dom.resolve(),args.probe,
        args.frontend_cache.resolve() if args.frontend_cache else None)
