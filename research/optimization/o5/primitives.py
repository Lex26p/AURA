"""Observe the published Q4 provider objects in isolated lifecycle and channel workloads."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ARCHIVE = ROOT/"evidence/core1/r19-q4-products.zip"
OUTPUT = ROOT/"evidence/optimization/o5-primitives.json"
OBJECTS = ("execution-workers.o","execution-ownership.o","regions.o")
WORKERS = {"calloc":"team_alloc","free":"team_free","pthread_create":"create","pthread_join":"join",
           "pthread_cond_wait":"wait","pthread_cond_broadcast":"broadcast",
           "pthread_cond_destroy":"cond_destroy","pthread_mutex_destroy":"mutex_destroy"}
CHANNELS = {"memcpy":"copy","memset":"clear","pthread_mutex_lock":"mutex_lock","pthread_mutex_unlock":"mutex_unlock",
            "pthread_rwlock_wrlock":"write_lock","pthread_rwlock_rdlock":"read_lock",
            "pthread_rwlock_trywrlock":"try_lock","pthread_rwlock_unlock":"rwunlock"}
FLAGS = ["-std=c11","-O2","-Wall","-Wextra","-Werror","-fno-pie","-pthread"]


def sha(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()


def command(args,**kw):
    result = subprocess.run(args,capture_output=True,text=True,timeout=60,**kw)
    if result.returncode:
        raise RuntimeError((list(map(str,args)),result.returncode,result.stdout[-750:],result.stderr[-2500:]))
    return result.stdout


def build(work,ir):
    if ir:
        read = lambda n:(ir/n).read_bytes()
        link_bytes = read("runtime-link.json")
        data = {name:read(name) for name in OBJECTS}
    else:
        with ZipFile(ARCHIVE) as z:
            prefix = "q4/program.build/"
            link_bytes = z.read(prefix+"runtime-link.json")
            data = {name:z.read(prefix+name) for name in OBJECTS}
    link = json.loads(link_bytes)
    ids = {}
    for name,raw in data.items():
        ids[name] = sha(raw)
        assert ids[name]==link["objectHashes"][name]
        (work/name).write_bytes(raw)
    tool_ids = {}
    for name in ("cc","objcopy"):
        exe = Path(shutil.which(name)).resolve()
        tool_ids[name] = {"version":command([exe,"--version"]).splitlines()[0],"hash":sha(exe.read_bytes())}
    for name,renames in zip(OBJECTS,(WORKERS,CHANNELS)):
        undefined = {row.split()[-1] for row in command(["nm","-u",work/name]).splitlines()}
        if set(renames)-undefined:
            raise ValueError(f"Unexpected imports of {name}: {set(renames)-undefined}")
        args=["objcopy"]
        for symbol,target in renames.items():
            args.extend(["--redefine-sym",symbol+"=o5_"+target])
        command([*args,work/name,work/("observed-"+name)])
    binaries = {}
    for mode in ("plain","observed"):
        pre="" if mode=="plain" else "observed-"
        for label,obj in (("team","execution-workers.o"),("channel","execution-ownership.o")):
            exe=work/(mode+"-"+label)
            deps = [work/(pre+obj)]
            if label=="channel":
                deps.append(work/"regions.o")
            command(["cc",*FLAGS,"-static","-no-pie","-Wl,--build-id=none",HERE/(label+"_probe.c"),
                     HERE/"primitives_observer.c",*deps,"-o",exe])
            binaries[exe.name]=sha(exe.read_bytes())
    return {"objects":ids,"runtimeLinkHash":sha(link_bytes),"executables":binaries,
            "tools":tool_ids,"host":platform.release(),"flags":FLAGS,
            "scripts":{n:sha((HERE/n).read_bytes()) for n in ("primitives.py","team_probe.c","channel_probe.c",
                                                               "primitives.h","primitives_observer.c")}}


def samples(exe,args,cpus):
    env={k:v for k,v in os.environ.items() if not k.startswith("AURA_")}
    lines=command([exe,*map(str,args)],env=env,preexec_fn=lambda:os.sched_setaffinity(0,cpus))
    return [json.loads(line) for line in lines.splitlines()]


def expected(task,rounds):
    value=(task+1)**2
    for _ in range(rounds):
        value=(value*6364136223846793005+1442695040888963407) % (1<<64)
    return value


def lifecycle(work,cpus):
    cases={}
    shapes=[("empty",0,0),("oneShort",1,0),("eightShort",8,0),("eightLong",8,80000)]
    oracle = {label:[expected(i,rounds) for i in range(n)] for label,n,rounds in shapes}
    for wi,workers in enumerate(w for w in (1,2,4,6) if w<=len(cpus)):
        for si,(label,n,rounds) in enumerate(shapes):
            modes=("plain","observed") if (wi+si)%2==0 else ("observed","plain")
            runs={}
            for mode in modes:
                rows=samples(work/(mode+"-team"),[workers,n,rounds,5],cpus[:workers])
                assert len(rows)==5
                for r in rows:
                    assert r.pop("results")==oracle[label]
                    assert r["firstEntryNs"]+r["callbackSpanNs"]+r["lastExitToReturnNs"]==r["elapsedNs"]
                    assert r["creates"]==r["joins"]==(workers if mode=="observed" else 0)
                runs[mode]={"firstGroup":rows[0],"nextGroups":rows[1:]}
            cases[f"w{workers}/{label}"]=runs
    return cases


def channels(work,cpus):
    cases={}
    for typ,(name,width) in enumerate((("u64",8),("vec",24),("record",256))):
        for parallel in (0,1):
            runs={}
            modes=("plain","observed") if (typ+parallel)%2==0 else ("observed","plain")
            for mode in modes:
                rows=samples(work/(mode+"-channel"),[typ,parallel,4],cpus[:parallel+1])
                controls=rows.pop(0)
                assert controls=={"empty":3,"full":1,"finishWhileQueued":5,"closedSend":2,"closedReceive":2}
                guards=rows.pop()
                assert guards["increments"]==2048 and len(rows)==4
                for row in rows:
                    n=row["items"]
                    assert n==192 and row["width"]==width
                    assert row["vecFinishes"]==(n if typ==1 else 0)
                    assert row["ownerReleases"]==(n if typ==2 else 0)
                    assert row["pendingRetries"]==int(typ==2)
                    if not parallel:
                        assert row["full"]==row["empty"]==0
                    if mode=="observed":
                        for key,failures,clears in (("send","full",bool(typ)),("receive","empty",True)):
                            info=row[key]
                            assert info["locks"]==n+row[failures]
                            assert info["copies"]==n and info["copiedBytes"]==n*width
                            assert info["clears"]==n*clears and info["clearedBytes"]==n*width*clears
                        assert row["close"]["locks"]==2
                        assert guards["lane0"]["locks"]==guards["lane1"]["locks"]==1024
                runs[mode]={"trials":rows[1:],"guard":guards,"refusedVecMoves":controls}
            cases[f"{name}/{'pairedThreads' if parallel else 'singleThread'}"]=runs
    return cases


def physical_cpus():
    cores={}
    for cpu in sorted(os.sched_getaffinity(0)):
        p=Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        cores.setdefault(((p/"physical_package_id").read_text(),(p/"core_id").read_text()),cpu)
    return list(cores.values())


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ir",type=Path,help="directory containing a built Q4 runtime-link.json and provider objects")
    parser.add_argument("--output",type=Path,default=OUTPUT)
    args=parser.parse_args()
    cpus=physical_cpus()[:6]
    assert len(cpus)>=4,cpus
    with TemporaryDirectory(prefix="aura-o5-primitives-") as tmp:
        work=Path(tmp)
        pins=build(work,args.ir)
        brackets=sorted(samples(work/"plain-team",[],cpus[:1]))
        assert len(brackets)==513
        result={"format":"AURA.O5.Primitives/1","cpuSet":cpus,"provider":pins,
                "clockPairNs":{"min":brackets[0],"median":brackets[len(brackets)//2],"max":brackets[-1]},
                "lifecycle":lifecycle(work,cpus),"channels":channels(work,cpus)}
    args.output.write_text(json.dumps(result,sort_keys=True,separators=(",",":"))+"\n")
    print("Accepted",len(result["lifecycle"]),"team scenarios and",len(result["channels"]),"channel scenarios")
