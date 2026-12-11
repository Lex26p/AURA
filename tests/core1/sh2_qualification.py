"""Reproduce the SH2 qualification on Linux x86-64. Owner policy and golden files are read-only."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
from tempfile import TemporaryDirectory

from sh2_products import PINS, ROOT, load, save, sha


ENV = {"LC_ALL":"C","LANG":"C","PATH":"/usr/bin:/bin","PYTHONHASHSEED":"11","PYTHONDONTWRITEBYTECODE":"1"}
CHECKS = {
    "T1":("source bytes, snapshot substitution, truncation","boundary / wire"),
    "T2":("raw identity, canonical equivalence and exact reader rejection","golden / boundary"),
    "T3":("actual insertion order, qualified provenance and exact first failure","historical / boundary"),
    "T4":("integers, file, project, metering and arithmetic before allocation","golden / boundary / wire"),
    "T5":("resource refusal, cleanup and successful next invocation","wire"),
    "T6":("role-limited sealed image, one-field negatives and R9 rebuild","admission"),
    "T7":("accepted R16 plus independent ET_REL and ELF refusals, recovery","products / review"),
    "T8":("controlled edit, rejected edit, conflict and cold caches","r17"),
    "T9":("two clean directories and repeat with exact identities, R19/O8","products / regressions")}


def version(command):
    p = subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=ENV,check=True)
    return p.stdout.decode().splitlines()[0]


def qualify(directory):
    if not __debug__ or platform.system()!="Linux" or platform.machine()!="x86_64":
        raise RuntimeError("Qualification requires Linux x86-64 and enabled Python assertions")
    environment = dict(ENV)
    # Git reads the user's existing trust configuration for Windows-mounted working trees.
    if "HOME" in os.environ:
        environment["HOME"] = os.environ["HOME"]
    if os.environ.get("TMPDIR"):
        environment["TMPDIR"] = os.environ["TMPDIR"]
    def git(*args):
        return subprocess.check_output(["git",*args],cwd=ROOT,env=environment,text=True).strip()
    checkout = {"revision":git("rev-parse","HEAD"),"workingTreeClean":not git("status","--porcelain")}
    probe = directory/"participant"/"program"
    commands = {}
    def run(label, args, data=None):
        argv = ["python3","-B",*map(str,args)]
        p = subprocess.run(argv,cwd=ROOT,env=environment,capture_output=True,timeout=2400)
        if p.returncode:
            raise RuntimeError(f"{label} exited {p.returncode}\n{(p.stdout+p.stderr).decode(errors='replace')[-6000:]}")
        details = load(data) if data else (json.loads(p.stdout) if label in ("prepare","wire") else p.stdout.decode().strip())
        print(f"PASS {label}",flush=True)
        return {"argv":argv,"expectedExit":0,"actualExit":p.returncode,"result":details}
    commands["prepare"] = run("prepare",["tools/sh2_prepare.py","--output",probe])
    plans = {
        "historical":(["tests/core1/sh2_golden.py","--historical"],None),
        "golden":(["tests/core1/sh2_golden.py"],None),
        "wire":(["tests/core1/sh2_wire_controls.py",probe],None)}
    for label, script, with_component in (
            ("admission","admission_test",True),("boundary","boundary",True),("products","products",True),
            ("r17","r17",True),("review","review",True),("regressions","regressions",False)):
        outfile = directory/(label+".json")
        flags = ["--component",probe] if with_component else []
        if label == "admission":
            flags.append("--r9")
        plans[label] = ([f"tests/core1/sh2_{script}.py",*flags,"--output",outfile],outfile)
    with ThreadPoolExecutor(max_workers=3) as pool:
        tasks = {pool.submit(run,label,*plan):label for label,plan in plans.items()}
        for task in as_completed(tasks):
            commands[tasks[task]] = task.result()
    versions = {tool:{"path":shutil.which(tool,path=ENV["PATH"]),"version":version([tool,"--version"])}
                for tool in ("python3","cc","as","ld","nm","readelf","objdump","git","bwrap")}
    authority = load(ROOT/"manifests/sh2-admission.json")
    return {"format":"AURA.SH2.Qualification/1","status":"Accepted","target":"linux-x86_64-sysv",
            "checkout":checkout,"baseline":"27df20171f5182889212acd7a54c715327351d3a","p0":authority["parent"]["git"],
            "environment":{**environment,"AURA_SH2_COMPONENT":None,"AURA_MAX_PROJECT_BYTES":None,
                           "AURA_MAX_SPECIALIZATIONS":None},
            "platform":{"os":platform.freedesktop_os_release()["PRETTY_NAME"],"kernel":platform.release(),
                        "libc":version(["getconf","GNU_LIBC_VERSION"]),"tools":versions},
            "inputs":{"ownerPolicy":sha(ROOT/"manifests/sh2-admission.json"),"productPins":sha(PINS),
                      "golden":sha(ROOT/"evidence/self-hosting/sh2-golden.json")},
            "groups":{k:{"expected":v[0],"observations":v[1],"actual":"Passed"} for k,v in CHECKS.items()},
            "commands":commands}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,default=ROOT/"build/core1/sh2/qualification.json")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="aura-sh2-qualification-") as tmp:
        report = qualify(Path(tmp))
    save(args.output,report)
    print("SH2 T1-T9 passed:",args.output,flush=True)
