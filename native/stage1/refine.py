"""Split only selected compiler units at existing DefIDs while retaining their verified producers."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path
import time

from native.frontend.config import binding
from native.semantic.build import make_module
from native.stage1 import build, link as linker, reserve, selection, strict
from w5.publish import atomic
from w5.support import bounded, check, parse, sha, wire

BASE_TASKS=build.tasks
VERIFY_PRODUCERS=linker.verify_producers


def projections(projects,root,order,whole):
    units=BASE_TASKS(projects,root)
    original_count=len(units)
    selected=order+whole
    check(len(set(selected))==len(selected) and all(0<=n<original_count for n in selected),
          "InvalidConfiguration","distinct original compiler-unit slots")
    entries=[]
    for index in order:
        group,pid,owner,raw,exports,_=units[index]
        check(group not in ("integer","compiler") and len(exports)>1,"ResourceLimit","indivisible definition at "+str(index))
        definitions=projects[group][1]["modules"][0]["definitions"]
        by_name={f["id"]:f for f in definitions}
        graph=build.graph(definitions)
        produced=[]
        for ordinal,name in enumerate(exports):
            source,imports=make_module([by_name[name]],by_name,pid)
            check(set(imports)==graph[name]-{name},"BuildIdentity","preserved definition calls: "+name)
            task=(group,pid,owner,source,[name],imports)
            slot=len(units) if ordinal else index
            if ordinal:
                units.append(task)
            else:
                units[index]=task
            produced.append({"unit":slot,"definition":name,"source":sha(source)})
        entries.append({"originalUnit":index,"originalSource":sha(raw),"subunits":produced})
    return units,{"rule":"whole definitions, original slot for first; append remaining in selected order",
                  "originalUnits":original_count,"order":order,"groups":entries,"extendedWallUnits":whole}


def settings(front,dom,cache,seconds):
    baseline=reserve.base_inputs()
    original_profile=strict.profiles(front,dom,cache)
    original_seals={**baseline["bootstrap"],"nativeTools":original_profile}
    original_id=sha(wire({**baseline,"bootstrap":original_seals}))
    check(type(seconds) is int and strict.PHASE_SECONDS<=seconds<=3600,"InvalidConfiguration","bounded phase wall limit")
    with binding(strict,"PHASE_SECONDS",seconds):
        direct=strict.profiles(front,dom)
        cached=strict.profiles(front,dom,cache)
    extension={"mode":"strict-unit-resources","baseStage0BuildID":original_id,"phaseWallSeconds":seconds,
               "nativeTools":direct,"cachedNativeTools":cached,"implementation":sha(bounded(__file__))}
    seals={**original_seals,"reserve":extension}
    new_id=sha(wire({**baseline,"bootstrap":seals}))
    return original_id,new_id,seals


def produce(job,*,old_id,changed,whole,front,dom,cache,index_hash,seconds):
    direct=job[-3] in changed
    if not direct and job[-3] not in whole:
        return strict.strict_unit((*job[:-1],old_id),front=front,dom=dom,cache=cache,index_hash=index_hash)
    folder=job[-2]/"objects"/f"{job[-3]:03d}"
    folder.mkdir(parents=True,exist_ok=True)
    original=strict.require_native
    metrics={"unit":job[-3],"source":sha(job[3]),"stage0":job[-1],"phaseWallSeconds":seconds,"phases":{}}
    def timed(stage,native,reference,producers,**kw):
        operation=original(stage,native,reference,producers,**kw)
        def execute(*args):
            metrics["current"]=stage
            atomic(folder/"attempt.json",wire(metrics))
            start=time.monotonic_ns()
            cpu=time.process_time_ns()
            result=operation(*args)
            metrics["phases"][stage]={"wallMs":round((time.monotonic_ns()-start)/1e6,2),
                                      "cpuMs":round((time.process_time_ns()-cpu)/1e6,2)}
            metrics["current"]=None
            atomic(folder/"attempt.json",wire(metrics))
            return result
        return execute
    with binding(strict,"PHASE_SECONDS",seconds),binding(strict,"require_native",timed):
        row=strict.strict_unit(job,front=front,dom=dom,cache=None if direct else cache,
                               index_hash=None if direct else index_hash)
    row["phaseWallSeconds"]=seconds
    row["sourceUnitMode"]="whole-definition subdivision" if direct else "original unit"
    atomic(folder/"receipt.json",wire(row))
    return row


def split_tasks(projects,root,*,order,whole):
    return projections(projects,root,order,whole)[0]


def check_producers(plan,projects,providers):
    inputs=plan["stage0Inputs"]
    context=inputs["bootstrap"]
    extra=context["reserve"]
    check(extra["mode"]=="strict-unit-resources" and extra["implementation"]==sha(bounded(__file__)),
          "BuildIdentity","native partition producer")
    changed={s["unit"] for e in plan["partition"]["groups"] for s in e["subunits"]}
    whole=set(plan["partition"]["extendedWallUnits"])
    unchanged=set(range(len(plan["units"]))) - changed - whole
    groups=((unchanged,extra["baseStage0BuildID"],context["nativeTools"]),
            (whole,plan["stage0BuildID"],extra["cachedNativeTools"]),
            (changed,plan["stage0BuildID"],extra["nativeTools"]))
    for numbers,producer,profile in groups:
        rows=[r for r in plan["units"] if r["unit"] in numbers]
        check(all(r["stage0"]==producer for r in rows),"BuildIdentity","original native per-unit producer identity")
        # Run the same native and W1-handoff verification against each producer's
        # actual configuration. The original receipts and object identities are retained.
        view={**plan,"units":rows,"stage0Inputs":{**inputs,"bootstrap":{**context,"nativeTools":profile}}}
        VERIFY_PRODUCERS(view,projects,providers)


def link(out):
    plan=parse(bounded(out/"objects.json"))
    order=plan["partition"]["order"]
    whole=plan["partition"]["extendedWallUnits"]
    def tasks(projects,root):
        units,expected=projections(projects,root,order,whole)
        check(expected==plan["partition"],"BuildIdentity","canonical unit subdivision")
        return units
    with binding(linker,"tasks",tasks),binding(linker,"verify_producers",check_producers):
        return selection.link(out)


def run(out,jobs,front,dom,cache,order,whole,seconds,original_only):
    check(jobs>0 and (order or whole),"InvalidConfiguration","workers and selected original units")
    out.mkdir(parents=True,exist_ok=True)
    old_id,new_id,seals=settings(front,dom,cache,seconds)
    projects,root,_=selection.load()
    units,partition=projections(projects,root,order,whole)
    changed={r["unit"] for e in partition["groups"] for r in e["subunits"]}
    worker=partial(produce,old_id=old_id,changed=changed,whole=set(whole),front=front,dom=dom,cache=cache,seconds=seconds,
                   index_hash=seals["nativeTools"]["frontendCorpus"]["index"])
    if original_only is not None:
        check(set(original_only)<=set(order+whole),"InvalidConfiguration","selected original units for preflight")
        indices=[i for i in whole if i in original_only]
        indices.extend(r["unit"] for e in partition["groups"] if e["originalUnit"] in original_only for r in e["subunits"])
        with ProcessPoolExecutor(max_workers=min(jobs,len(indices))) as pool:
            pending=[pool.submit(worker,(*units[i],i,out,new_id)) for i in indices]
            return [f.result() for f in pending]
    with (binding(build,"attest",lambda:seals),binding(build,"build_unit",worker),
          binding(build,"load",selection.load),binding(build,"tasks",partial(split_tasks,order=order,whole=whole))):
        plan=build.compile_all(out,jobs)
    check(plan["stage0BuildID"]==new_id and settings(front,dom,cache,seconds)==(old_id,new_id,seals),
          "BuildIdentity","native partition producers changed during build")
    plan["partition"]=partition
    selection.finish(plan,out)
    return plan


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--frontend",type=Path)
    parser.add_argument("--frontend-cache",type=Path)
    parser.add_argument("--dom",type=Path)
    parser.add_argument("--split",action="append",type=int,default=[],help="original slot, in pinned append order")
    parser.add_argument("--long",action="append",type=int,default=[],help="keep this original unit and extend its wall ceiling")
    parser.add_argument("--phase-seconds",type=int,default=strict.PHASE_SECONDS)
    parser.add_argument("--only",action="append",type=int,help="preflight units for these selected original slots")
    parser.add_argument("--jobs",type=int,default=2)
    parser.add_argument("--link",action="store_true")
    args=parser.parse_args()
    if args.link:
        link(args.output.resolve())
    else:
        if not (args.frontend and args.dom and args.frontend_cache and (args.split or args.long)):
            parser.error("compilation requires --frontend, --dom, --frontend-cache and --split or --long")
        run(args.output.resolve(),args.jobs,args.frontend.resolve(),args.dom.resolve(),
            args.frontend_cache.resolve(),args.split,args.long,args.phase_seconds,args.only)
