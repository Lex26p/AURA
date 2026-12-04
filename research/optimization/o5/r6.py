"""Observe the hosted R6 scheduler, independently of the R15 application scheduler."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"tests/core1"))
from concurrency_package import CC_FLAGS, LINK_FLAGS

BUILD=ROOT/"build/core1/o5/r6"
REPORT=ROOT/"evidence/optimization/o5-r6.json"
BASE="0364d1cc160c3415df827ab0d169978e5ae27334"
INPUTS=("concurrency.c","concurrency.h","allocation.c","allocation.h")
CASES={"empty":(0,1,0),"single":(1,1,0),"squares":(8,1,0),"long":(8,1,350000),
       "queue48":(48,1,0),"threeGroups":(8,3,0)}


def sha(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()


def instrument(source):
    def insert(before,after,count=1):
        nonlocal source
        if source.count(before)!=count:
            raise ValueError("R6 observation site changed: "+before)
        source=source.replace(before,after)
    insert("static Word bad(Word code)",'#include "r6_probe.h"\nstatic Word bad(Word code)')
    for original,replacement in (("pthread_mutex_lock(&registry_lock);","o5_lock();"),
                                 ("pthread_mutex_unlock(&registry_lock);","o5_unlock();"),
                                 ("pthread_cond_broadcast(&changed);","o5_notify();"),
                                 ("pthread_join(threads[i],NULL);","o5_join_thread(threads[i]);")):
        assert original in source
        source=source.replace(original,replacement)
    insert("pthread_create(&threads[nworkers],NULL,run_worker,NULL)","o5_create(&threads[nworkers],run_worker)")
    wait="pthread_cond_wait(&changed,&registry_lock);"
    insert("while (!queue_count && !stopping) "+wait,"while (!queue_count && !stopping) o5_wait(1);")
    assert wait in source
    source=source.replace(wait,"o5_wait(0);")
    insert("static void enqueue(Task *t) {","static void enqueue(Task *t) {\n    o5_enqueue(t->id);")
    insert("Task *t=task_find(ready[queue_head]);",
           "Ns find_start=o5_now();\n        dispatch_lookup=1;\n        Task *t=task_find(ready[queue_head]);\n"
           "        dispatch_lookup=0;\n        dispatch_ns+=o5_now()-find_start;\n        o5_dequeue(t->id);")
    insert("if (tasks[i].id==id) return tasks+i;",
           "if ((++task_rows,dispatch_rows+=dispatch_lookup,tasks[i].id==id)) return tasks+i;")
    insert("if (groups[i].id==id) return groups+i;","if ((++group_rows,groups[i].id==id)) return groups+i;")
    insert("if (v->id && v->custody==t->id &&", "if ((++view_rows,v->id) && v->custody==t->id &&")
    insert("if (!b->owner || b->custody!=t->id) continue;","if ((++buffer_rows,!b->owner) || b->custody!=t->id) continue;")
    insert("if (p->id && p->custody==t->id &&","if ((++provider_rows,p->id) && p->custody==t->id &&")
    insert("if (cells[i].id && cells[i].holder==t->id)", "if ((++cell_rows,cells[i].id) && cells[i].holder==t->id)")
    insert("cleanup_task(t);\n    t->state=C_DONE;",
           "Ns cleaning=o5_now();\n    cleanup_task(t);\n    cleanup_ns+=o5_now()-cleaning;\n"
           "    t->state=C_DONE;\n    o5_done(t->id);")
    insert("g->joined=1;","g->joined=1;\n    o5_joined(g->count);")
    return source


def build(variant):
    root=ROOT/"runtime"
    src={n:(root/n).read_bytes() for n in INPUTS}
    if variant=="base":
        for n,v in src.items():
            assert subprocess.check_output(["git","show",BASE+":runtime/"+n],cwd=ROOT)==v
    output=BUILD/variant
    output.mkdir(parents=True,exist_ok=True)
    measured=instrument(src["concurrency.c"].decode()).encode()
    pins={"runtime":{n:sha(v) for n,v in src.items()},"instrumentedUnit":sha(measured),
          "ccFlags":CC_FLAGS,"ldFlags":LINK_FLAGS,"elf":{},"runtimeObjects":{}}
    with TemporaryDirectory(prefix="aura-o5-r6-") as t:
        w=Path(t)
        (w/"observed.c").write_bytes(measured)
        for mode,unit in (("plain",root/"concurrency.c"),("observed",w/"observed.c")):
            obj=w/"runtime.o"
            subprocess.run(["cc",*CC_FLAGS,"-I",root,"-I",HERE,"-c",unit,"-o",obj],check=True)
            driver=w/"driver.o"
            flags=["-DTRACE"] if mode=="observed" else []
            subprocess.run(["cc",*CC_FLAGS,*flags,"-I",root,"-c",HERE/"r6_driver.c","-o",driver],check=True)
            exe=w/"program"
            subprocess.run(["cc",*LINK_FLAGS,obj,driver,"-o",exe],check=True)
            shutil.copy2(exe,output/mode)
            pins["elf"][mode]=sha(exe.read_bytes())
            pins["runtimeObjects"][mode]=sha(obj.read_bytes())
        contract=w/"controls"
        subprocess.run(["cc",*CC_FLAGS,"-I",root,ROOT/"tests/core1/concurrency_runtime.c",
                        root/"concurrency.c",*LINK_FLAGS,"-o",contract],check=True)
        result=subprocess.run([contract],check=True,capture_output=True,timeout=35)
        assert not result.stderr
        pins["existingControl"]={"case":"tests/core1/concurrency_runtime.c","elf":sha(contract.read_bytes()),
                                 "stdout":result.stdout.decode().splitlines(),"exit":result.returncode}
    return pins


def result_word(x,iterations):
    # Exponentiate an affine map instead of repeating the driver's recurrence.
    mul,add=1664525,1013904223
    value=x*x
    mask=(1<<32)-1
    while iterations:
        if iterations&1:
            value=(mul*value+add)&mask
        mul,add=mul*mul & mask,add*(mul+1) & mask
        iterations>>=1
    return value


def run(program,case,cores):
    count,groups,rounds=CASES[case]
    env={name:value for name,value in os.environ.items() if not name.startswith("AURA_")}
    env.update(AURA_WORKERS=str(len(cores)),LC_ALL="C")
    proc=subprocess.run([program,str(count),str(groups),str(rounds)],check=True,capture_output=True,
                        timeout=30,env=env,preexec_fn=lambda:os.sched_setaffinity(0,cores))
    assert not proc.stderr
    result={"groups":[]}
    metrics={}
    distribution=[]
    tail=[]
    results=[]
    for line in proc.stdout.decode().splitlines():
        name,*words=line.split()
        if name=="metric":
            field,v=words
            assert field not in metrics
            metrics[field]=int(v)
            continue
        fields=list(map(int,words))
        if name=="run":
            result.update(zip(("wallNs","cpuNs","rssKiB","voluntarySwitches","involuntarySwitches","shutdownNs"),fields,strict=True))
        elif name=="group":
            result["groups"].append(dict(zip(("openNs","spawnNs","joinNs","dropNs"),fields,strict=True)))
        elif name=="values":
            results.append(fields)
        elif name=="task":
            distribution.append(fields)
        elif name=="joinTail":
            tail+=fields
        else:
            raise ValueError(name)
    expected=[result_word(i,rounds) for i in range(1,count+1)]
    assert results==[expected]*groups and len(result["groups"])==groups
    result["orderedOutput"]=sha(json.dumps(results,separators=(",",":")).encode())
    if program.name=="observed":
        assert metrics["creates"]==metrics["joins"]==len(cores)
        assert metrics["enqueues"]==metrics["dequeues"]==metrics["finishes"]==count*groups
        assert metrics["dispatch_rows"]==groups*count*(count+1)//2
        assert metrics["view_rows"]==1024*count*groups and metrics["buffer_rows"]==512*count*groups
        assert metrics["provider_rows"]==0 and metrics["cell_rows"]==32*count*groups
        assert len(distribution)==count*groups and len(tail)==groups
        result.update(counters=metrics,taskIntervalsNs=distribution,joinTailNs=tail)
    return result


def describe(values):
    if not values:
        return {"n":0}
    ordered=sorted(values)
    return {"n":len(ordered),"p50":statistics.median(ordered),"p95":ordered[math.ceil(.95*len(ordered))-1],
            "max":ordered[-1]}


def physical_cores():
    by_core={}
    for cpu in sorted(os.sched_getaffinity(0)):
        topology=Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        key=tuple((topology/f).read_text().strip() for f in ("physical_package_id","core_id"))
        by_core.setdefault(key,cpu)
    return list(by_core.values())


def measure(variant,out):
    pins=build(variant)
    cores=physical_cores()
    assert len(cores)>=4
    widths=[1,2,4]+([6] if len(cores)>=6 else [])
    data={}
    for n in widths:
        for case in (CASES if n==2 else ("squares","long","queue48")):
            key=f"{case}/w{n}"
            mask=cores[:n]
            programs={m:BUILD/variant/m for m in ("plain","observed")}
            run(programs["plain"],case,mask)
            plain=[run(programs["plain"],case,mask) for _ in range(2)]
            observed=run(programs["observed"],case,mask)
            plain.append(run(programs["plain"],case,mask))
            raw=observed["taskIntervalsNs"]
            stats={label:describe([r[i] for r in raw]) for i,label in
                   ((1,"readyToRunning"),(2,"runningToDone"),(3,"useful"))}
            data[key]={"plain":plain,"observed":observed,"plainWall":describe([r["wallNs"] for r in plain]),
                       "observedLatencyNs":stats,"aaDeltaNs":plain[1]["wallNs"]-plain[0]["wallNs"],
                       "observerDeltaNs":observed["wallNs"]-statistics.median(r["wallNs"] for r in plain)}
    raw={"format":"AURA.O5.R6/1","variant":variant,"baseRevision":BASE,"build":pins,"cases":CASES,
         "cpusByWorkerCount":{str(n):cores[:n] for n in widths},"samples":data,
         "harness":{p.name:sha(p.read_bytes()) for p in (Path(__file__),HERE/"r6_driver.c",HERE/"r6_probe.h")}}
    out.write_text(json.dumps(raw,sort_keys=True,separators=(",",":"))+"\n")
    print("Accepted R6 lifecycle, ordered slots, FIFO, cleanup, wakeups and",len(data),"scenarios")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant",choices=("base","candidate"))
    parser.add_argument("--output",type=Path,default=REPORT)
    args=parser.parse_args()
    measure(args.variant,args.output)
