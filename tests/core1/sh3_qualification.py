"""Reproduce the native definition index qualification from a full Linux checkout."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory

from sh2_products import ROOT,load,save,sha
from sh2_qualification import ENV,version
from sh3_golden import BASE,PIN as GOLD
from sh3_products import PINS

SH2="8775d2f3b977b9fc8fb09d70daaa4b7160167646"
GROUPS={
    "T1":("fd leak and insertion-order defect measured before and after","admission order"),
    "T2":("pinned Core1 ELF returns exact indexes from different inputs","prepare wire vectors"),
    "T3":("14 historical first outcomes and actual insertion prefixes, including late failures","historicalCases matrix"),
    "T4":("offline legacy poison, downstream object identities, plan, SIR and historical R11 execution","products review"),
    "T5":("ordering/reference/budget/transport failures and next successful invocation","wire order products"),
    "T6":("role-specific owner admission, sealed executable and explicit refusal","admission"),
    "T7":("external pinned R16, separate index/receipt/object/image mutations, previous usable publication","products review"),
    "T8":("current ordinary, SH2, public R17 edit, refusal and conflict plus original SH2 qualification","r17 products historicalSH2 sh2Golden sh2Boundary"),
    "T9":("exact products twice from clean directories, repeat, historical comparison and deterministic failure","products matrix")}


def qualify(directory):
    if not __debug__ or platform.system()!="Linux" or platform.machine()!="x86_64":
        raise RuntimeError("Linux x86-64 with Python assertions required")
    env=dict(ENV)
    if "HOME" in os.environ:
        env["HOME"]=os.environ["HOME"]
    def command(args,*,cwd=ROOT):
        return subprocess.check_output(args,cwd=cwd,env=env,text=True).strip()
    revision=command(["git","rev-parse","HEAD"])
    clean=not command(["git","status","--porcelain"])
    assert not command(["git","diff",BASE,"--","evidence/self-hosting/sh2*",
                        "evidence/self-hosting/SH2_ACCEPTANCE.md","manifests/sh2-admission.json"])
    probe=directory/"probe"/"program"
    index=directory/"index"/"program"
    results={}
    def run(label,argv,output=None,*,cwd=ROOT):
        p=subprocess.run(list(map(str,argv)),cwd=cwd,env=env,capture_output=True,timeout=3600)
        if p.returncode:
            raise RuntimeError(f"{label} exited {p.returncode}\n{(p.stdout+p.stderr).decode(errors='replace')[-6000:]}")
        details=load(output) if output else p.stdout.decode().strip()
        print(f"PASS {label}",flush=True)
        return {"argv":list(map(str,argv)),"exit":p.returncode,"expectedExit":0,"result":details}
    python=["python3","-B"]
    def historical():
        old=directory/"sh2"
        command(["git","clone","--quiet","--shared","--no-checkout",ROOT,old])
        command(["git","checkout","--quiet","--detach",SH2],cwd=old)
        outfile=directory/"historical-sh2.json"
        row=run("historicalSH2",[*python,"tests/core1/sh2_qualification.py","--output",outfile],outfile,cwd=old)
        report=row["result"]
        assert report["checkout"]=={"revision":SH2,"workingTreeClean":True} and report["status"]=="Accepted"
        assert len(report["groups"])==9 and all(r["actualExit"]==0 for r in report["commands"].values())
        row["result"]={"checkout":report["checkout"],"groups":report["groups"],
                       "acceptedProducts":report["commands"]["products"]["result"]["T7"]["trusted"],
                       "inputs":report["inputs"],"r9":report["commands"]["admission"]["result"]["historicalRecovery"]}
        return row
    with ThreadPoolExecutor(max_workers=4) as pool:
        tasks={pool.submit(historical):"historicalSH2"}
        prepared={pool.submit(run,label,[*python,"tools/"+script,"--output",path]):label
                  for label,script,path in (("prepare","sh3_prepare.py",index),("prepareSH2","sh2_prepare.py",probe))}
        for task in as_completed(prepared):
            results[prepared[task]]=task.result()
        dual=["--component",index,"--sh2-component",probe]
        plans={"historicalCases":("sh3_golden.py",[]),"sh2Golden":("sh2_golden.py",[]),
               "sh2Boundary":("sh2_boundary.py",["--component",probe]),
               "matrix":("sh3_cases.py",["--component",index]),"wire":("sh3_wire_controls.py",["--component",index]),
               "vectors":("sh3_independent_vectors.py",["--component",index]),
               "order":("sh3_order.py",["--component",index]),"admission":("sh3_admission_test.py",dual),
               "products":("sh3_products.py",dual),"r17":("sh2_r17.py",["--component",probe]),
               "review":("sh3_review.py",["--component",index])}
        for label,(script,flags) in plans.items():
            path=directory/(label+".json") if flags else None
            argv=[*python,"tests/core1/"+script,*flags,*(["--output",path] if path else [])]
            tasks[pool.submit(run,label,argv,path)]=label
        for task in as_completed(tasks):
            results[tasks[task]]=task.result()
    return {"format":"AURA.SH3.Qualification/1","status":"Accepted","checkout":{"revision":revision,"workingTreeClean":clean},
            "baseline":BASE,"target":"linux-x86_64-sysv","environment":env,"kernel":platform.release(),
            "os":platform.freedesktop_os_release()["PRETTY_NAME"],"libc":version(["getconf","GNU_LIBC_VERSION"]),
            "tools":{n:version([n,"--version"]) for n in ("python3","cc","as","ld","git","bwrap","objdump","readelf")},
            "pins":{"golden":sha(GOLD),"products":sha(PINS),"owner":sha(ROOT/"manifests/sh3-admission.json")},
            "groups":{k:{"expected":v[0],"observations":v[1].split(),"actual":"Passed"} for k,v in GROUPS.items()},
            "commands":results}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,default=ROOT/"build/core1/sh3/qualification.json")
    a=p.parse_args()
    with TemporaryDirectory(prefix="aura-sh3-qualification-") as work:
        report=qualify(Path(work))
    save(a.output,report)
    print("SH3 T1-T9 passed:",a.output)
