"""Verify R10 registry population, provider failures and the public R6 pool client."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/"build/core1/r10/registry"
REPORT=ROOT/"evidence/core1/r10-registries.json"
RUNTIME=ROOT/"runtime"
TESTS=ROOT/"tests/core1"


def sha(path):
    return "sha256:"+hashlib.sha256(path.read_bytes()).hexdigest()


def run(command,code=0,env=None):
    proc=subprocess.run(command,cwd=ROOT,env=env,capture_output=True,timeout=420)
    if proc.returncode!=code or proc.stderr:
        raise RuntimeError((command,proc.returncode,proc.stdout.decode(errors="replace")[-2000:],
                            proc.stderr.decode(errors="replace")[-2000:]))
    return proc.stdout


def execute_native(name,units,headers,flags=()):
    exe=OUT/name
    command=["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-no-pie",*flags,*units,"-o",exe]
    run(command)
    output=run([exe]).decode().splitlines()
    return {"elf":sha(exe),"exit":0,"observations":output,"ccFlags":command[1:command.index(units[0])],
            "sources":{str(p.relative_to(ROOT)):sha(p) for p in (*units,*headers)}}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler",type=Path,default=ROOT/"build/core1/r9/compiler/core1c")
    p.add_argument("--reuse-client",action="store_true",help="verify the already published client and all current source receipts")
    args=p.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    headers=[RUNTIME/"allocation.c",RUNTIME/"allocation.h"]
    registries=execute_native("registries",[TESTS/"r10_registries.c"],headers)
    workers=execute_native("workers",[TESTS/"r10_workers.c",RUNTIME/"concurrency.c"],
                           [*headers,RUNTIME/"concurrency.h"],["-pthread"])
    cleanup=execute_native("worker-cleanup",[TESTS/"r10_worker_cleanup.c"],
                           [*headers,RUNTIME/"concurrency.c",RUNTIME/"concurrency.h"],["-pthread"])
    legacy5=execute_native("r5-contracts",[TESTS/"runtime_contracts.c",RUNTIME/"allocation.c"],
                           [RUNTIME/"allocation.h"])
    legacy6=execute_native("r6-contracts",[TESTS/"concurrency_runtime.c",RUNTIME/"concurrency.c"],
                           [*headers,RUNTIME/"concurrency.h"],["-pthread"])
    source=ROOT/"examples/hardening/registry-workers.cj1"
    exe=OUT/"aura-workers"
    if not args.reuse_client:
        result=json.loads(run(["sh","aura","build",source,"--compiler",args.compiler,"--output",exe]))
        assert result["status"]=="Accepted" and result["published"],result
    manifest=json.loads(Path(str(exe)+".manifest.json").read_bytes())
    ir=Path(str(exe)+".build")
    link=json.loads((ir/"runtime-link.json").read_bytes())
    assert manifest["compiler"]["artifactHash"]==sha(args.compiler)
    assert manifest["artifactHash"]==link["artifactHash"]==sha(exe)
    assert all(sha(ir/name)==h for name,h in manifest["intermediates"].items())
    assert all(sha(RUNTIME/name)==h for name,h in link["sources"].items())
    assert manifest["catalogHashes"]["scalable-allocation"]==sha(ROOT/"catalog/scalable-allocation.json")
    assert link["callbackIDs"]=={"app.pooled":1}
    for workers_config in ("1","2"):
        assert not run([exe],19,dict(os.environ,AURA_WORKERS=workers_config))
    result={"format":"AURA.Core1.RegistryAcceptance/1","status":"Accepted",
            "cCompiler":run(["cc","--version"]).decode().splitlines()[0],
            "registries":registries,"workers":workers,"workerCleanup":cleanup,
            "previousAllocation":legacy5,"previousConcurrency":legacy6,
            "client":{"source":"examples/hardening/registry-workers.cj1","sourceHash":sha(source),
                      "elf":sha(exe),"buildID":manifest["buildID"],"compiler":manifest["compiler"],
                      "runtimeSources":link["sources"],"intermediates":manifest["intermediates"],
                      "callbackIDs":link["callbackIDs"],"workerConfigurations":[1,2],"exit":19,
                      "stdout":"","stderr":""}}
    REPORT.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print(f"Accepted {len(registries['observations'])} registry groups, {len(workers['observations'])} worker groups, "
          f"R5/R6 runtime suites, two executions of {sha(exe)}")


if __name__=="__main__":
    main()
