"""Measure the guarded allocation READ on actual R6 workers, using the shipping tool flags."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
OUT=ROOT/"build/core1/o4/obs"
REPORT=ROOT/"evidence/optimization/o4-measurements.json"
BASE="c82f9280da5d53a07df015d9520f0303a8095f47"
INPUTS=("allocation.c","allocation.h","concurrency.c","concurrency.h")
CC=["-std=c11","-O2","-Wall","-Wextra","-Werror","-fno-pie","-fno-ident","-pthread"]
LINK=["-static","-no-pie","-pthread","-Wl,--build-id=none,--discard-none,-z,noexecstack,--no-undefined"]
SIZES=(8,64,576)
OPS=32768
TRACED_OPS=2048


def digest(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()


def write(path,value):
    path.write_text(json.dumps(value,sort_keys=True,separators=(",",":"))+"\n")


def load(path):
    return json.loads(path.read_bytes())


def once(source,before,after):
    if source.count(before)!=1:
        raise ValueError("observer insertion site changed: "+before[:80])
    return source.replace(before,after)


def instrument(src, *, count_rows):
    # Scope insertions to the real lookup and safe ABI wrapper. Time and counts
    # are confined to the worker's active read loop in this diagnostic object.
    alloc=src["allocation.c"].decode()
    start=alloc.index("static Buffer *buffer_by_id(")
    end=alloc.index("static View *view_by_id(",start)
    lookup=alloc[start:end]
    lookup=once(lookup,"    if (owner) EACH_RECORD",
                "    if (o4_probe.active) { ++o4_probe.searches; o4_probe.mismatches+=(owner!=o4_probe.owner); }\n"
                "    if (owner) EACH_RECORD")
    lookup=once(lookup,"if (b->owner==owner)",
                "if ((o4_probe.active ? (++o4_probe.visited, 1) : 1) && b->owner==owner)")
    lookup=once(lookup,"return b;","{ if (o4_probe.active) ++o4_probe.found; return b; }")
    observed_alloc=alloc[:start]+lookup+alloc[end:]

    runtime=src["concurrency.c"].decode()
    start=runtime.index("Word aura_r6_safe_r5(")
    end=runtime.index("Word aura_r6_safe_stack(",start)
    wrapper=runtime[start:end]
    wrapper=once(wrapper,"    pthread_mutex_lock(&registry_lock);",
                 "    int sample=o4_probe.active && op==R5_READ;\n"
                 "    uint64_t request=sample ? o4_clock() : 0;\n"
                 "    pthread_mutex_lock(&registry_lock);\n"
                 "    uint64_t acquired=sample ? o4_clock() : 0;")
    wrapper=once(wrapper,"    pthread_mutex_unlock(&registry_lock);",
                 "    uint64_t release=sample ? o4_clock() : 0;\n"
                 "    pthread_mutex_unlock(&registry_lock);\n"
                 "    if (sample) { ++o4_probe.lock_count; o4_probe.wait_ns+=acquired-request;"
                 " o4_probe.hold_ns+=release-acquired; }")
    runtime=runtime[:start]+wrapper+runtime[end:]
    return '#include "probe.h"\n'+once(runtime,'#include "allocation.c"',observed_alloc if count_rows else alloc)


def build(variant,ref):
    dest=OUT/variant
    dest.mkdir(parents=True,exist_ok=True)
    files={n:(subprocess.check_output(["git","show",ref+":runtime/"+n],cwd=ROOT)
              if ref else (ROOT/"runtime"/n).read_bytes()) for n in INPUTS}
    if variant=="base":
        for name,raw in files.items():
            assert raw==subprocess.check_output(["git","show",BASE+":runtime/"+name],cwd=ROOT)
    manifest={"runtime":{n:digest(raw) for n,raw in files.items()},"products":{},
              "cc":subprocess.check_output(["cc","--version"],text=True).splitlines()[0],
              "ccFlags":CC,"linkFlags":LINK,"benchSource":digest((HERE/"read_bench.c").read_bytes()),
              "probeHeader":digest((HERE/"probe.h").read_bytes())}
    with TemporaryDirectory(prefix="aura-o4-build-") as tmp:
        work=Path(tmp)
        for n,raw in files.items():
            (work/n).write_bytes(raw)
        diagnostic=instrument(files,count_rows=True)
        (work/"observed.c").write_text(diagnostic)
        manifest["instrumentedSource"]=digest(diagnostic.encode())
        lock_probe=instrument(files,count_rows=False)
        (work/"lock.c").write_text(lock_probe)
        manifest["lockOnlySource"]=digest(lock_probe.encode())
        for name,unit in (("plain","concurrency.c"),("observed","observed.c"),("lock","lock.c")):
            obj=work/(name+".o")
            subprocess.run(["cc",*CC,"-I.", "-I",HERE,"-c",unit,"-o",obj],cwd=work,check=True)
            client=work/"client.o"
            subprocess.run(["cc",*CC,"-I.", "-I",HERE,"-c",HERE/"read_bench.c","-o",client],cwd=work,check=True)
            image=work/name
            subprocess.run(["cc",*LINK,client,obj,"-o",image],cwd=work,check=True)
            shutil.copy2(image,dest/name)
            manifest["products"][name]={"elf":digest(image.read_bytes()),"runtimeObject":digest(obj.read_bytes())}
    write(dest/"build.json",manifest)


def cases():
    for size in SIZES:
        for place,pos in (("first",0),("middle",size//2),("last",size-1),("stale",size-1)):
            yield f"n{size}/{place}/w1",(size,pos,1,place=="stale")
    for workers in (2,4):
        for place in ("last","stale"):
            yield f"n576/{place}/w{workers}",(576,575,workers,place=="stale")


def measure(variant,mode,case,cpus=None):
    n,pos,workers,stale=case
    dest=OUT/variant
    path=dest/mode
    iterations=TRACED_OPS if mode=="observed" else OPS
    env={k:v for k,v in os.environ.items() if not k.startswith("AURA_")}
    # Launch and setup are outside the timed region. Only the worker loops
    # and their overlapping scheduling intervals contribute to wall and CPU.
    affinity=(lambda: os.sched_setaffinity(0,cpus[:workers])) if cpus else None
    proc=subprocess.run([path,str(n),str(pos),str(workers),str(iterations),"stale" if stale else "ok"],
                        capture_output=True,env=env,preexec_fn=affinity,timeout=30,check=True)
    assert not proc.stderr,proc.stderr
    r=json.loads(proc.stdout)
    assert r["completed"]==iterations and r["errors"]==r["wrongSearchID"]==0 and r["peakWorkers"]==workers
    assert r["checksum"]==(0 if stale else 81723541*iterations)
    if mode=="observed":
        lookups=1 if stale or variant=="candidate" else 2
        assert r["lockCount"]==iterations and min(r["lockWaitNs"],r["lockHoldNs"])>0
        assert r["searches"]==iterations*lookups and r["found"]==(0 if stale else r["searches"]),r
        # The two smaller cases fit the built-in 512 records. 576 fills that
        # span plus one page of 64. No second dynamic page reorders this fixture.
        assert r["visited"]==r["searches"]*(max(512,n) if stale else pos+1),r
    elif mode=="lock":
        assert r["searches"]==0 and r["lockCount"]==iterations and min(r["lockWaitNs"],r["lockHoldNs"])>0
    else:
        assert r["searches"]==r["lockCount"]==0
    return r


def initial(variant):
    result={}
    for key,case in cases():
        result[key]={m:measure(variant,m,case) for m in ("observed","plain")}
    write(OUT/variant/"initial.json",result)
    print(variant,len(result),"workloads accepted",flush=True)


def timing_cpus():
    allowed=sorted(os.sched_getaffinity(0))
    cores={}
    for cpu in allowed:
        topology=Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        core=tuple((topology/key).read_text().strip() for key in ("physical_package_id","core_id"))
        cores.setdefault(core,cpu)
    return list(dict.fromkeys([*cores.values(),*allowed]))[:4]


def series():
    builds={v:load(OUT/v/"build.json") for v in ("base","candidate")}
    for v,m in builds.items():
        for k,p in m["products"].items():
            assert digest((OUT/v/k).read_bytes())==p["elf"]
    raw={v:load(OUT/v/"initial.json") for v in builds}
    pairs={}
    locks={}
    calibration={}
    cpus=timing_cpus()
    for key,case in cases():
        focus=key in ("n8/first/w1","n576/last/w1","n576/last/w2","n576/last/w4","n576/stale/w1")
        if focus:
            calibration[key]=[[measure("base","plain",case,cpus),measure("base","plain",case,cpus)] for _ in range(2)]
        paired=[]
        lock_timing=[]
        orders=["AB","BA","AB","BA"] if focus else ["BA"]
        for order in orders:
            pair={}
            for letter in order:
                v={"A":"base","B":"candidate"}[letter]
                pair[v]=measure(v,"plain",case,cpus)
            paired.append({"order":order,"samples":pair})
            if focus:
                pair={}
                for letter in order:
                    v={"A":"base","B":"candidate"}[letter]
                    pair[v]=measure(v,"lock",case,cpus)
                lock_timing.append({"order":order,"samples":pair})
        pairs[key]=paired
        if lock_timing:
            locks[key]=lock_timing
    comparison={}
    for key,rows in pairs.items():
        comparison[key]={"wall":paired_result(rows,"wallNs",calibration.get(key,[])),
                         "cpu":paired_result(rows,"workerCpuNs"),
                         "medianThroughputReadsPerSecond":{
                             v:statistics.median(OPS*1e9/r["samples"][v]["wallNs"] for r in rows) for v in builds}}
        if key in locks:
            comparison[key]["readLockHold"]=paired_result(locks[key],"lockHoldNs")
            comparison[key]["readLockWait"]=paired_result(locks[key],"lockWaitNs")
    result={"format":"AURA.O4.Measurements/1","baseline":BASE,"builds":builds,"initial":raw,
            "observer":digest(Path(__file__).read_bytes()),"cases":dict(cases()),"plainOperations":OPS,
            "observedOperations":TRACED_OPS,"AA":calibration,"pairs":pairs,"lockOnlyPairs":locks,
            "comparison":comparison,
            "environment":{"kernel":platform.release(),"arch":platform.machine(),"cpus":sorted(os.sched_getaffinity(0)),
                           "timingCpusByWorkerCount":{str(k):cpus[:k] for k in (1,2,4)},
                           "cpu":next(s.split(":",1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                                      if s.startswith("model name"))}}
    write(REPORT,result)
    print("Accepted",sum(map(len,pairs.values())),"paired measurements",flush=True)


def paired_result(pairs,metric,aa=()):
    values={v:[r["samples"][v][metric]/OPS for r in pairs] for v in ("base","candidate")}
    deltas=[b-a for a,b in zip(values["base"],values["candidate"])]
    median=statistics.median(deltas)
    result={"nsPerRead":{v:statistics.median(xs) for v,xs in values.items()},
            "medianDeltaNsPerRead":median,"deltaRangeNsPerRead":[min(deltas),max(deltas)],
            "candidateLowerPairs":sum(d<0 for d in deltas),"pairs":len(deltas)}
    if aa:
        noise=max(abs(b[metric]-a[metric])/OPS for a,b in aa)
        result["maxAbsAADeltaNsPerRead"]=noise
        result["consistentlyLower"]=(len(pairs)>=4 and max(deltas)<0 and
                                     -median>max(noise,0.05*result["nsPerRead"]["base"]))
    return result


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("base","candidate","pairs"))
    parser.add_argument("--ref",help="build the same runtime units from an exact Git revision")
    args=parser.parse_args()
    if args.action=="pairs":
        series()
    else:
        build(args.action,args.ref)
        initial(args.action)
