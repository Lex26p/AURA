"""Exercise the native scheduler, independent workers, permissions and recovery."""
import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from stand import ENV, ROOT, Project, native, require, save, sha


def call(name, cap, data, after=()):
    return dict(id=name, call=cap, input=data, after=list(after))


def section(model, tasks):
    model = deepcopy(model)
    model["parallel"].pop("expected", None)
    model["parallel"]["tasks"] = tasks
    return model


def setup(args, base, model, db=None, file=None, db_timeout=5000, db_limit=2):
    p = Project(args.exe, base)
    p.run("new")
    p.register(file or args.file, ROOT/"demo/file-manifest.json", timeout=5500)
    db = db or args.db
    config = dict(executable=str(db), sha256=sha(db), timeoutMs=db_timeout, maxProcesses=db_limit)
    p.run("register", ROOT/"demo/db-manifest.json", save(base/"install-db.json", config))
    p.run("init", save(base/"model.json", model))
    p.run("deploy", "orders-demo")
    document = base/"policy.txt"
    document.write_bytes(b"OPEN")
    data = base/"inventory.bin"
    data.touch()
    p.grant("inventory", data)
    p.grant("seed", data, write=True)
    p.grant("policyFile", document)
    p.run("p-prepare", "batch", "R1")
    return p


def runs(p):
    return {r["task"]: r for r in p.data("p-trace", "batch")["runs"]}


def overlap(a, b):
    return a["epoch"] == b["epoch"] and max(a["beginNs"], b["beginNs"]) < min(a["endNs"], b["endNs"])


def begin(p):
    return subprocess.Popen([p.exe,p.path,"p-execute","batch"],env=ENV,stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,encoding="utf-8")


def await_start(p, task, child):
    until=time.monotonic()+12
    while time.monotonic()<until:
        require(child.poll() is None, "scheduler exited before observation")
        if any(t["task"]==task and t["phase"]=="started" for t in p.data("p-show","batch")["tasks"]):
            return
        time.sleep(.015)
    raise AssertionError("missing started task "+task)


def success(child):
    out,err=child.communicate(timeout=25)
    require(child.returncode==0,err)
    return json.loads(out)


def finish(p):
    result=p.data("p-execute","batch")
    require(result["complete"] and "match run=batch" in p.run("p-replay","batch"),"incomplete execution or replay")
    return result


def order_batch(a, base, model):
    p=setup(a,base,model,db=a.slowdb,file=a.slowfile)
    p.run("p-prepare","second","R1",code=1)
    result=finish(p)
    tasks=model["parallel"]["tasks"]
    require([r["task"] for r in result["published"]]==[t["id"] for t in tasks],"publication order")
    require(result["oracle"]["status"]=="pass" and result["state"]==model["parallel"]["expected"]["state"],"business oracle")
    require(result["state"]["stock"]==0 and result["state"]["accepted"]=={"A":75} and
            result["state"]["declined"]=={"B":90},"double allocation or price mismatch")
    trace=runs(p)
    pair=lambda alias:[trace[t["id"]] for t in tasks if t.get("call")==alias]
    readers=pair("inventory")
    writers=pair("seed")
    require(len(readers)==2 and overlap(*readers),"database reads did not physically overlap")
    require(len(writers)==2 and writers[0]["endNs"]<=writers[1]["beginNs"],"conflicting writes not serialized")
    require(any(overlap(x,y) for x in pair("policyFile") for y in writers+readers),"different adapters did not overlap")
    print("PASS 02/03/04/05 separate adapters and shared database readers overlapped; writes serialized; A won the last unit")
    public=base/"public"
    p.run("export-offline",public)
    (base/"inventory.bin").unlink()
    (base/"policy.txt").unlink()
    require(native(a.exe,public,"p-replay","batch")==p.run("p-replay","batch"),"offline replay differs")
    native(a.exe,public,"p-execute","batch",code=1)
    from parallel_integrity import check_parallel_integrity
    check_parallel_integrity(p, public)
    if a.image: a.image.write_bytes((public/"project.aura").read_bytes())
    print("PASS 11 offline replay after removing database and policy file; exported project cannot start work")
    return result,trace


def compute(a,base):
    ident=["var","state"]
    lit=lambda v:["lit","Int",v]
    arg=["var","input"]
    body=["iterate","n",lit(0),arg,["lt",["var","n"],arg],["add",["var","n"],lit(1)]]
    jobs=[dict(id=x,compute="work",publish="sum",after=[],input=35000) for x in ("first","second")]
    sample={"format":"AURA23","types":{},"stateType":"Int","initial":0,"functions":{},
            "events":{"work":{"input":"Int","result":"Int","next":ident,"out":body},
                      "sum":{"input":"Int","result":"Int","next":["add",ident,arg],"out":arg}},
            "contract":{"properties":[],"cases":[{"name":"small","steps":[{"event":"work","input":3,"expect":3,"state":[{"path":[],"equals":0}]}]}]},
            "parallel":{"workers":2,"pending":2,"adapterLimits":{},"sharedReads":[],"tasks":jobs,"expected":{"state":70000}}}
    p=Project(a.exe,base)
    p.run("init",save(base/"model.json",sample))
    p.run("p-prepare","batch","R1")
    r=finish(p)
    t=runs(p)
    require(r["state"]==70000 and overlap(t["first"],t["second"]),"pure computations did not overlap")
    p.run("p-prepare","next","R1")
    print("PASS 01 two independent real 35000-iteration computations physically overlapped")
    return r,t


def reordered(a,base,model):
    jobs=[call("seed","seed",{"key":"SKU-RED","value":"available"}),call("f","policyFile",{},["seed"]),
          call("d","inventory",{"key":"SKU-RED"},["seed"])]
    reports=[]
    observations=[]
    for i,(db,file) in enumerate(((a.db,a.slowfile),(a.slowdb,a.file))):
        p=setup(a,base/str(i),section(model,jobs),db=db,file=file)
        reports.append(finish(p))
        t=runs(p)
        require(overlap(t["f"],t["d"]),"observations did not overlap")
        observations.append(t["f"]["endNs"]<t["d"]["endNs"])
    require(observations==[False,True] and reports[0]==reports[1],"logical change under reversed physical completion")
    print("PASS 06 forced opposite physical completion orders; all public logical fields identical")
    return reports[0]


def faults(a,base,model):
    jobs=[call("write","seed",{"key":"SKU-RED","value":"available"}),call("policy","policyFile",{}),
          call("consumer","inventory",{"key":"SKU-RED"},["write"])]
    results={}
    for name,worker in (("crash",a.crash),("timeout",a.timeout)):
        p=setup(a,base/name,section(model,jobs),db=worker,db_timeout=2300)
        if name=="timeout":
            process=begin(p)
            try:
                await_start(p,"write",process)
                until=time.monotonic()+8
                while time.monotonic()<until:
                    rows={s["task"]:s["phase"] for s in p.data("p-show","batch")["tasks"]}
                    if rows["write"]=="started" and rows["policy"]=="observed":break
                    time.sleep(.02)
                else:raise AssertionError("independent file did not finish while timed-out write was in flight")
                visible=p.data("p-results","batch")
                require(visible["published"]==[] and "tasks" not in visible,
                        "late result escaped the ordered publication boundary")
                r=success(process)
            finally:
                if process.poll() is None:process.kill();process.communicate()
        else:r=finish(p)
        require([x["status"] for x in r["published"]]==["unknown","success","blocked"],"failure propagation")
        require(p.run("p-replay","batch").startswith("match"),"failed history does not replay")
        results[name]=r
    print("PASS 07/08 adapter crash and timeout stayed local; separate policy read completed and dependent work was blocked")
    return results


def revoke(a,base,model):
    jobs=[call(x,"policyFile",{}) for x in ("current","waiting","cancel")]
    p=setup(a,base,section(model,jobs),file=a.slowfile)
    child=begin(p)
    try:
        await_start(p,"current",child)
        p.run("p-execute","batch",code=1)
        p.run("revoke","R1","policyFile")
        p.grant("policyFile",base/"policy.txt")
        p.run("p-cancel","batch","cancel")
        p.run("p-cancel","batch","current",code=1)
        r=success(child)
    finally:
        if child.poll() is None:child.kill();child.communicate()
    require([x["status"] for x in r["published"]]==["success","revoked","cancelled"],"revocation semantics")
    require(set(runs(p))=={"current"} and p.run("p-replay","batch").startswith("match"),"revoked task reached worker")
    print("PASS 09 in-flight read kept its grant; prepared operation rejected after regrant; cancelled operation never launched")
    return r


def recovery(a,base,model):
    jobs=[call("write","seed",{"key":"once","value":"committed"}),call("policy","policyFile",{})]
    p=setup(a,base,section(model,jobs),db=a.timeout,db_timeout=7500)
    child=begin(p)
    try:
        await_start(p,"write",child)
        receipt={"id":"0"*64,"key":"once","value":"committed","code":"ok"}
        committed_size=20+len(json.dumps(receipt,separators=(",",":")).encode())
        until=time.monotonic()+5
        while time.monotonic()<until:
            rows={s["task"]:s["phase"] for s in p.data("p-show","batch")["tasks"]}
            if rows["policy"]=="observed" and (base/"inventory.bin").stat().st_size==committed_size:break
            time.sleep(.025)
        else:raise AssertionError("missing committed write and observed peer before forced host stop")
        child.kill()
        child.communicate(timeout=8)
        require(child.returncode!=0,"host was not killed")
    finally:
        if child.poll() is None:child.kill();child.communicate()
    # A killed Windows coordinator may leave the job worker releasing its exclusive file handle.
    deadline=time.monotonic()+5
    while True:
        try:
            before=(base/"inventory.bin").read_bytes()
            break
        except PermissionError:
            if os.name!="nt" or time.monotonic()>=deadline:
                raise
            time.sleep(.02)
    require(len(before)==committed_size and before.endswith(b"CMT1"),"host interrupted before receipt was committed")
    r=finish(p)
    require([x["status"] for x in r["published"]]==["unknown","success"] and
            before==(base/"inventory.bin").read_bytes() and set(runs(p))=={"policy"},"physical retry or lost peer")
    print("PASS 10 host killed after database commit; durable peer preserved and ambiguous write was not relaunched")
    return r


def quota(a,base,model):
    tasks=[call("write","seed",{"key":"SKU-RED","value":"available"}),
           call("one","inventory",{"key":"SKU-RED"},["write"]),call("two","inventory",{"key":"SKU-RED"},["write"])]
    p=setup(a,base,section(model,tasks),db=a.slowdb,db_limit=1)
    r=finish(p)
    t=runs(p)
    require(r["adapterLimits"]["record-db-v1"]==1 and not overlap(t["one"],t["two"]),
            "private adapter ceiling exceeded")
    print("PASS resource profile: owner allows two, private installation allows one, database reads serialize")
    return r


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe",type=Path)
    for key in ("db","file","slowdb","slowfile","crash","timeout"):
        parser.add_argument("--"+key,type=Path)
    for key in ("report","image","timings"):
        parser.add_argument("--"+key,type=Path)
    a=parser.parse_args()
    a.exe=a.exe.resolve(strict=True)
    for key,folder,name in (("db","adapters","aura-record-db"),("file","adapters","aura-file-reader"),
                            ("slowdb","fixtures","aura-db-slow"),("slowfile","fixtures","aura-file-slow"),
                            ("crash","fixtures","aura-db-crash"),("timeout","fixtures","aura-db-timeout")):
        setattr(a,key,(getattr(a,key) or a.exe.parent/folder/(name+a.exe.suffix)).resolve(strict=True))
    model=json.loads((ROOT/"demo/orders.json").read_bytes())
    with tempfile.TemporaryDirectory(prefix="aura20-check-") as work:
        base=Path(work)
        evidence={}
        evidence["compute"],cpu=compute(a,base/"compute")
        evidence["orders"],io=order_batch(a,base/"orders",model)
        evidence["opposite"]=reordered(a,base/"opposite",model)
        evidence.update(faults(a,base/"failures",model))
        evidence["revoked"]=revoke(a,base/"revoke",model)
        evidence["recovery"]=recovery(a,base/"restart",model)
        evidence["quotas"]=quota(a,base/"quota",model)
        wire=(json.dumps(evidence,sort_keys=True,ensure_ascii=False,separators=(",",":"))+"\n").encode()
        if a.report:a.report.write_bytes(wire)
        if a.timings:save(a.timings,{"compute":cpu,"orders":io})
        print("logical-bytes="+str(len(wire))+" sha256="+hashlib.sha256(wire).hexdigest())
