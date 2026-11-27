"""Drive a live shop, including owner controls, host failure and read-only payment recovery."""
import argparse
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

from stand import ENV, ROOT, Project, native, require, save, sha


APP="shop"


def order(identity,sku="cup",qty=1):
    return {"id":identity,"sku":sku,"qty":qty}


class Shop(Project):
    def __init__(self, exe,work,worker,model,timeout=5000):
        super().__init__(exe,work)
        self.run("new")
        self.register(worker,ROOT/"demo/pay-manifest.json",timeout=timeout)
        self.run("init",save(work/"model.json",model))
        self.run("deploy","shop-demo")
        self.ledger=work/"payments.bin"
        self.ledger.touch()
        self.grant("payment",self.ledger,write=True)
        r=self.data("s-start",APP,"R1")
        require(r["mode"]=="running","service not open")

    def submit(self,n,value,*,entry="order",source="user",code=0):
        f=save(self.work/"input.json",value)
        if code:return self.run("s-submit",APP,source,str(n),entry,f,code=code)
        return self.data("s-submit",APP,source,str(n),entry,f)

    def status(self):
        return self.data("s-status",APP)

    def results(self):
        r=[]
        while True:
            page=self.data("s-results",APP,str(len(r)),"32")
            r.extend(page)
            if len(page)<32:return r

    def wait(self,child,condition):
        end=time.monotonic()+20
        while time.monotonic()<end:
            if child.poll() is not None:
                out,err=child.communicate()
                raise AssertionError(f"daemon exited {child.returncode}: {err} {out}")
            s=self.status()
            if condition(s):return s
            time.sleep(.02)
        raise AssertionError("timed out waiting for expected service state")

    def drained(self,child):
        return self.wait(child,lambda s:s["pending"]==0 and s["roots"]==0)

    @contextmanager
    def serving(self):
        child=subprocess.Popen([self.exe,self.path,"s-serve",APP],env=ENV,stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE,encoding="utf-8")
        try:
            yield child
        finally:
            if child.poll() is None:
                try:
                    self.run("s-stop",APP)
                    child.communicate(timeout=14)
                finally:
                    if child.poll() is None:
                        child.kill();child.communicate()

    def public(self):
        require("match app=shop" in self.run("s-replay",APP),"service replay failed")
        return {"status":self.status(),"publications":self.results()}


def online(a,base,m):
    s=Shop(a.exe,base,a.pay,m)
    with s.serving() as child:
        idle=s.wait(child,lambda x:x["through"]==0)
        require(not idle["pending"] and not idle["published"],"empty shop created tasks")
        one=s.submit(1,order("A","tea"))
        require(one["status"]=="accepted","new root not accepted")
        s.drained(child)
        require(child.poll() is None,"service exited on empty queue")
        duplicate=s.submit(1,order("A","tea"))
        require(duplicate["status"]=="duplicate" and duplicate["task"]==one["task"],"incorrect duplicate handling")
        s.submit(1,order("changed"),code=1)
        require(s.submit(2,order("B","tea"))["status"]=="accepted","late order")
        s.drained(child)
        s.run("s-pause",APP)
        require(s.submit(3,order("bad","cup",0))["status"]=="paused","pause swallowed input")
        require(child.poll() is None,"pause stopped daemon")
        s.run("s-resume",APP)
        s.submit(3,order("bad","cup",0))
        s.submit(4,order("K","kit"))
        s.drained(child)
        s.submit(1,"B",entry="archive",source="component")
        s.drained(child)
        records=s.results()
        require([r["route"] for r in records if r["root"]==1]==["order","charge","notice"],"causal chain")
        chain=records[:3]
        require(chain[0]["children"]==[chain[1]["task"]] and chain[1]["parent"]==chain[0]["task"] and
                chain[2]["parent"]==chain[1]["task"] and chain[1]["origin"]=="adapter:pay-v1","missing causal provenance")
        by_root={k:[r for r in records if r["root"]==k] for k in range(1,6)}
        require(by_root[2][0]["delivery"]["output"]["notes"]==[{"order":"B","message":"sold-out"}],"last unit issued twice")
        require(by_root[3][0]["status"]=="error" and by_root[3][0]["error"]=="reject:quantity","failed task disappeared")
        st=s.status()["state"]
        require(st["orders"]["A"]["status"]=="paid" and st["notices"]["A"]=="paid" and st["stock"]["tea"]==0
                and st["orders"]["K"]["status"]=="declined" and st["stock"]["kit"]==2 and "B" not in st["orders"],
                "unexpected stock, payment or archive")
        s.run("s-stop",APP)
        out,err=child.communicate(timeout=8)
        require(child.returncode==0,(out,err))
    r=s.public()
    snapshot=base/"offline"
    s.run("export-offline",snapshot)
    s.ledger.unlink()
    require(native(a.exe,snapshot,"s-replay",APP)==s.run("s-replay",APP),"offline replay mismatch")
    native(a.exe,snapshot,"s-drain",APP,code=1)
    if a.image:a.image.write_bytes((snapshot/"project.aura").read_bytes())
    print("PASS 01/02 daemon stayed alive while idle and accepted later orders; pause/resume kept its PID")
    print("PASS 03/04 typed order -> payment receipt -> notification, IDs and parent links retained")
    print("PASS 06/07/10 last unit allocated once, duplicates and altered redelivery distinguished, bad order isolated")
    print("PASS 14 offline deterministic replay with payment ledger removed")
    return r


def queued(a,base,m):
    # Keep the same owner contract while making CPU work long enough to observe overlap.
    model=deepcopy(m)
    variable=["var","k"]
    bound=["lit","Int",60000]
    original=model["events"]["price"]["out"]
    model["events"]["price"]["out"]=["let","warmup",
        ["iterate","k",["lit","Int",0],bound,["lt",variable,bound],["add",variable,["lit","Int",1]]],original]
    s=Shop(a.exe,base,a.pay,model)
    first=s.submit(1,order("Q1","tea"));second=s.submit(2,order("Q2","tea"));third=s.submit(3,order("cancel"))
    require(s.submit(4,order("next"))["status"]=="queue-full","overflow accepted")
    require(s.status()["watermarks"]["user"]==3,"overflow consumed serial")
    require(s.data("s-cancel",APP,third["task"])["status"]=="cancelled","cancellation")
    s.run("s-stop",APP)
    require(s.submit(4,order("next"))["status"]=="stopped" and not s.status()["published"],"queued work was lost or processed")
    s.run("s-resume",APP)
    s.run("s-drain",APP)
    t=s.data("s-trace",APP)
    slices={v["task"]:v for v in t["runs"]}
    x,y=slices[first["task"]],slices[second["task"]]
    require(x["epoch"]==y["epoch"] and min(x["endNs"],y["endNs"])>max(x["beginNs"],y["beginNs"]),
            "independent event computations did not physically overlap")
    require(third["task"] not in slices,"cancelled task physically ran")
    require(s.submit(4,order("next"))["status"]=="accepted","backpressure retry failed")
    s.run("s-drain",APP)
    s.run("s-stop",APP)
    r=s.public()
    require(r["status"]["state"]["orders"]["Q1"]["status"]=="paid" and
            r["status"]["state"]["orders"]["Q2"]["status"]=="sold-out","lost concurrent update")
    print("PASS 05 independent event computations overlap; exclusive publication protects inventory")
    print("PASS 08/09/11/12 queue-full left serial reusable, queued cancellation never started, persisted queue resumed")
    return r,t


def interrupted(a,base,m):
    s=Shop(a.exe,base,a.stall,m,timeout=8500)
    with s.serving() as process:
        s.submit(1,order("lost-reply"))
        # Both the length and commit trailer of the single receipt must be present.
        # Windows holds the ledger exclusively until the adapter process exits.
        receipt={"id":"0"*64,"key":"lost-reply","value":str(m["initial"]["prices"]["cup"]),"code":"ok"}
        committed_size=20+len(json.dumps(receipt,separators=(",",":")).encode())
        until=time.monotonic()+12
        while time.monotonic()<until:
            rows=s.data("s-tasks",APP)
            if any(x["route"]=="charge" and x["phase"]=="started" for x in rows) and s.ledger.stat().st_size==committed_size:break
            if process.poll() is not None:raise AssertionError(process.communicate())
            time.sleep(.02)
        else:raise AssertionError("test did not reach committed payment without reply")
        process.kill();process.communicate(timeout=8)
        require(process.returncode!=0,"host stop failed")
    until=time.monotonic()+5
    while True:
        try:
            before=s.ledger.read_bytes()
            break
        except PermissionError:
            if time.monotonic()>=until:raise
            time.sleep(.02)
    require(len(before)==committed_size and before.endswith(b"CMT1"),"host interrupted before receipt commit")
    s.run("s-drain",APP)
    s.run("s-stop",APP)
    result=s.public()
    payment=next(x for x in result["publications"] if x["route"]=="charge")
    require(payment["uncertain"] and payment["status"]=="success" and payment["evidence"]=="query","missing receipt recovery")
    require(s.ledger.read_bytes()==before and result["status"]["state"]["notices"]["lost-reply"]=="paid","payment resubmitted")
    return result


def absent(a,base,m):
    s=Shop(a.exe,base,a.before,m)
    s.submit(1,order("absent"))
    s.run("s-drain",APP);s.run("s-stop",APP)
    result=s.public()
    pay_row=next(x for x in result["publications"] if x["route"]=="charge")
    require(pay_row["uncertain"] and pay_row["status"]=="unknown" and pay_row["evidence"]=="query-absent" and
            result["status"]["state"]["orders"]["absent"]["status"]=="review" and s.ledger.stat().st_size==0,
            "absence treated as proof of failure or repeated")
    print("PASS 13 host killed after commit: new process queried the same operation ID; absent receipt stayed unknown")
    return result


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe",type=Path)
    for name in ("pay","stall","before"):cli.add_argument(name,type=Path,nargs="?")
    for name in ("report","timings","image"):cli.add_argument("--"+name,type=Path)
    a=cli.parse_args();a.exe=a.exe.resolve(strict=True)
    for key,folder,stem in (("pay","adapters","aura-payment"),("stall","fixtures","aura-payment-stall"),
                            ("before","fixtures","aura-payment-before")):
        setattr(a,key,(getattr(a,key) or a.exe.parent/folder/(stem+a.exe.suffix)).resolve(strict=True))
    model=json.loads((ROOT/"demo/shop-r1.json").read_bytes())
    with tempfile.TemporaryDirectory(prefix="aura21-shop-") as folder:
        base=Path(folder)
        result={"online":online(a,base/"online",model)}
        result["queued"],timings=queued(a,base/"queue",model)
        result["receipt"]=interrupted(a,base/"recovery",model)
        result["absent"]=absent(a,base/"absent",model)
        wire=(json.dumps(result,ensure_ascii=False,sort_keys=True,separators=(",",":"))+"\n").encode()
        if a.report:a.report.write_bytes(wire)
        if a.timings:save(a.timings,timings)
        print(f"logical-bytes={len(wire)} sha256={hashlib.sha256(wire).hexdigest()}")
