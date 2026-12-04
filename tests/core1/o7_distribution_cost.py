"""Measure the Q4 distribution copy against its verified parent on the same worker input."""
import json
import os
from pathlib import Path
import shutil
from statistics import median
import struct
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic_ns

from allocation_package import canonical, check, digest
from r19_workers import ROOT, SOURCE, load, qualify, sha


DIRECTORY=ROOT/"build/core1/o7"
EVIDENCE=ROOT/"evidence/optimization"
VALUES=list(range(1,9))
WORDS=[1,*VALUES]
EXPECTED=[1,9,0,*[value*value for value in VALUES],3,7,0,9,0,0]


def measure(command,work,env,**kwargs):
    stats=work/"time.txt"
    begin=monotonic_ns()
    result=subprocess.run(["/usr/bin/time","-o",stats,"-f","%e %M",*command],
                          env=env,capture_output=True,timeout=300,**kwargs)
    wall=monotonic_ns()-begin
    # GNU time may precede the final metric row with the child's nonzero status.
    seconds,rss=stats.read_text().splitlines()[-1].split()
    return result,{"gnuWallSeconds":float(seconds),"maxRssKiB":int(rss),"launcherWallNs":wall}


def pair_runs(images,work,env):
    data=struct.pack("<9Q",*WORDS)
    result_words=struct.pack("<17Q",*EXPECTED)
    rows=[]
    sequence=(("warmup","AB"),("control","AA"),("control","AA"),("pair","AB"),
              ("pair","BA"),("pair","AB"),("pair","BA"))
    for kind,order in sequence:
        samples=[]
        for side in order:
            actual,metrics=measure([images[side]],work,env,input=data)
            check(actual.returncode==0 and actual.stdout==result_words and not actual.stderr,("Q4",side))
            samples.append(metrics)
        rows.append({"kind":kind,"order":order,"samples":samples})
    summary={}
    for key in rows[0]["samples"][0]:
        deltas=[]
        controls=[]
        for row in rows:
            a,b=[v[key] for v in row["samples"]]
            if row["kind"]=="control":
                controls.append(b-a)
            if row["kind"]=="pair":
                deltas.append((b-a) if row["order"]=="AB" else (a-b))
        summary[key]={"AASecondMinusFirst":controls,"BMinusA":deltas,"median":median(deltas),
                      "min":min(deltas),"max":max(deltas)}
    return {"input":WORDS,"expectedOutput":EXPECTED,"stdout":digest(result_words),
            "trials":rows,"differences":summary}


def independent(images,manifest,work,env):
    parent=images["A"]
    candidate=work/"stripped"
    shutil.copyfile(images["B"],candidate)
    receipt=Path(str(parent)+".manifest.json")
    ir=Path(str(parent)+".build")
    Path(str(candidate)+".manifest.json").symlink_to(receipt)
    Path(str(candidate)+".build").symlink_to(ir,target_is_directory=True)
    tests={}
    for name,image,code in (("parent",parent,0),("distributionAgainstParent",candidate,1)):
        cmd=["sh",ROOT/"aura","verify",image,"--source",SOURCE,"--build-id",manifest["buildID"]]
        p,observation=measure(cmd,work,env)
        result=json.loads(p.stdout)
        check(p.returncode==code and not p.stderr,(name,result))
        if code==0:
            check(result["status"]=="Accepted" and result["artifactHash"]==sha(parent) and
                  result["buildID"]==manifest["buildID"] and not result["diagnostics"],result)
        else:
            check(result["status"]=="Rejected" and
                  [d["code"] for d in result["diagnostics"]]==["ELFIdentity"],result)
        tests[name]={"exit":code,"measurements":observation,"result":result}
    return tests


def main():
    images={"A":DIRECTORY/"inputs/q4/program","B":DIRECTORY/"symbols/q4-stripped"}
    manifest=load(Path(str(images["A"])+".manifest.json"))
    check(sha(images["A"])==manifest["artifactHash"],"parent identity")
    check(sha(images["B"])!=manifest["artifactHash"],"distinct distribution")
    cpus=sorted(os.sched_getaffinity(0))[-4:]
    os.sched_setaffinity(0,cpus)
    env={**os.environ,"LC_ALL":"C","PYTHONHASHSEED":"11"}
    env.pop("AURA_WORKER_TRACE_FD",None)
    with TemporaryDirectory(prefix="aura-o7-distribution-") as tmp:
        work=Path(tmp)
        timed=pair_runs(images,work,env)
        checks=[qualify(images["B"],workers,VALUES,work) for workers in (1,4)]
        print("Accepted 14 timing runs plus R19 worker/cleanup controls for 1 and 4 workers",flush=True)
        verified=independent(images,manifest,work,env)
    report={"format":"AURA.O7.DistributionCost/1","images":{k:sha(p) for k,p in images.items()},
            "parentBuildID":manifest["buildID"],"source":SOURCE.relative_to(ROOT).as_posix(),
            "cpuAffinity":cpus,"gnuTime":sha(Path("/usr/bin/time")),"workerOracle":sha(ROOT/"tests/core1/r19_workers.py"),
            "timings":timed,"distributionWorkerControls":checks,"R16":verified}
    (EVIDENCE/"o7-distribution-cost.json").write_bytes(canonical(report)+b"\n")
    print("Accepted R16 Verify of full Q4 and ELFIdentity rejection of a stripped copy under its parent manifest")


if __name__=="__main__":
    main()
