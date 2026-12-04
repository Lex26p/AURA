"""Run the guarded-read ABI controls and compare R5/R6 compatibility receipts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "build/core1/o4/contracts"
REPORT = ROOT / "evidence/optimization/o4-contracts.json"
BASE = "c82f9280da5d53a07df015d9520f0303a8095f47"
SUITES = {
    "o4_read_contracts": [],
    "runtime_contracts": ["runtime/allocation.c"],
    "concurrency_runtime": ["runtime/concurrency.c"],
    "r10_workers": ["runtime/concurrency.c"],
}
RUNTIME = ["runtime/"+name for name in ("allocation.c","allocation.h","concurrency.c","concurrency.h")]


def digest(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()


def sources(names):
    return {name:digest((ROOT/name).read_bytes()) for name in names}


def write(path, data):
    path.write_text(json.dumps(data,sort_keys=True,indent=2)+"\n",encoding="utf-8")


def collect(variant):
    out = OUT/variant
    out.mkdir(parents=True,exist_ok=True)
    pins = sources(RUNTIME)
    if variant=="base":
        assert pins=={k:digest(subprocess.check_output(["git","show",BASE+":"+k],cwd=ROOT)) for k in RUNTIME}
    env = {k:v for k,v in os.environ.items() if not k.startswith("AURA_")}
    env.update(LC_ALL="C",AURA_WORKERS="2")
    suites = {}
    for name,units in SUITES.items():
        flags = ["-std=c11","-O2","-Wall","-Wextra","-Werror","-no-pie"]
        if name!="runtime_contracts":
            flags.append("-pthread")
        test = "tests/core1/"+name+".c"
        image = out/name
        subprocess.run(["cc",*flags,test,*units,"-o",image],cwd=ROOT,env=env,check=True)
        proc = subprocess.run([image],env=env,cwd=ROOT,capture_output=True,check=True,timeout=60)
        assert not proc.stderr,proc.stderr
        rows = proc.stdout.decode().splitlines()
        observation = rows
        if name=="o4_read_contracts":
            observation = {}
            for row in rows:
                label, *words = row.split()
                assert len(words)==4 and label not in observation,row
                observation[label] = dict(zip(("value","status","reason","right"), map(int,words)))
        suites[name] = {"elf":digest(image.read_bytes()),"exit":proc.returncode,"stdoutHash":digest(proc.stdout),
                        "source":test,"sourceHash":sources([test])[test],"flags":flags,
                        "observations":observation}
    assert pins==sources(RUNTIME)
    receipt = {"runtime":pins,"workers":2,"cc":subprocess.check_output(["cc","--version"],text=True).splitlines()[0],
               "suites":suites}
    write(out/"receipt.json",receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant",choices=("base","candidate"))
    parser.add_argument("--report",type=Path,default=REPORT)
    args = parser.parse_args()
    run = collect(args.variant)
    if args.variant=="candidate":
        baseline = OUT/"base/receipt.json"
        if baseline.exists():
            old=json.loads(baseline.read_bytes())
        else:
            old=json.loads(REPORT.read_bytes())["base"]
        for name in SUITES:
            previous,current = old["suites"][name],run["suites"][name]
            assert all(previous[k]==current[k] for k in ("sourceHash","flags","exit","observations","stdoutHash")),name
        write(args.report,{"format":"AURA.O4.Contracts/1","baseRevision":BASE,"base":old,
                           "candidate":run,"observationsIdentical":True,"status":"Accepted"})
    print("Accepted",args.variant,", ".join(SUITES),flush=True)


if __name__=="__main__":
    main()
