"""Build and run the guarded-read CJ1 and three released clients through the AURA driver."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess

from allocation_contracts import EXAMPLES as R5_EXITS, ROOT, load, sha
from allocation_package import canonical, check_build_id, digest
from concurrency_contracts import EXAMPLES as R6_EXITS


OUT = ROOT/"build/core1/o4"
RECEIPT = ROOT/"evidence/optimization/o4-clients.json"
GDB = ROOT/"tests/core1/o4_guarded_read.gdb"
CASES = {
    "guarded-read":("examples/concurrency/guarded-read.cj1",7),
    "buffer":("examples/allocation/buffer.cj1",R5_EXITS["buffer"]),
    "moveBuffer":("examples/concurrency/moveBuffer.cj1",R6_EXITS["moveBuffer"]),
    "cancel":("examples/concurrency/cancel.cj1",R6_EXITS["cancel"]),
}


def observe(variant,image):
    proc = subprocess.run(["gdb","-nx","-q","-batch","-iex","set auto-load off","-x",GDB,image],
                          capture_output=True,text=True,timeout=60,check=True)
    if proc.stderr:
        raise ValueError(proc.stderr)
    receipt, = [json.loads(s.removeprefix("O4_COUNTS ")) for s in proc.stdout.splitlines()
                if s.startswith("O4_COUNTS ")]
    assert receipt["exit"]==7
    reads = receipt["reads"]
    assert len({s["owner"] for s in reads})==1
    assert Counter((s["index"],s["word"]) for s in reads)=={(0,0):2,(1,71001):3,(2,4294967295):2}
    expected = 2 if variant=="base" else 1
    for row in reads:
        assert row["searchIDs"]==[row["owner"]]*expected,row
    # Scheduling can interleave the workers in either order.
    reads.sort(key=lambda row:row["index"])
    return {"reads":reads,"totalSearches":sum(len(s["searchIDs"]) for s in reads),"exit":receipt["exit"],
            "workers":2,"gdbScriptHash":sha(GDB)}


def client(variant,name,existing):
    src,score = CASES[name]
    source = ROOT/src
    path = OUT/variant/name
    path.mkdir(parents=True,exist_ok=True)
    image = path/"program"
    if not existing:
        proc = subprocess.run(["sh",ROOT/"aura","build",source,"--output",image],
                              capture_output=True,text=True,timeout=600,check=True)
        built = json.loads(proc.stdout)
        assert not proc.stderr and built["published"] and built["status"]=="Accepted" and not built["diagnostics"]
    manifest = load(path/"program.manifest.json")
    link = load(path/"program.build/runtime-link.json")
    check_build_id(manifest,b"aura:core1-program:build:1\0")
    assert manifest["artifactHash"]==link["artifactHash"]==sha(image)
    assert manifest["sourceHash"]==digest(canonical(load(source))) and manifest["allocation"]["runtimeLink"]==link
    for leaf,expected in manifest["intermediates"].items():
        assert sha(path/"program.build"/leaf)==expected,leaf
    for leaf,expected in link["sources"].items():
        directory = ROOT/"native/core1-compiler" if leaf=="allocation.ld" else ROOT/"runtime"
        assert sha(directory/leaf)==expected,leaf
    assert link["validation"]["applicationBytes"]>0 and link["validation"]["relocations"]>0
    assert not link["validation"]["undefinedSymbols"]
    outcomes = []
    for workers in ([None] if name=="buffer" else [1,2,4]):
        env = {**os.environ,"LC_ALL":"C"}
        if workers:
            env["AURA_WORKERS"] = str(workers)
        run = subprocess.run([image],capture_output=True,env=env,timeout=15)
        assert (run.returncode,run.stdout,run.stderr)==(score,b"",b""),(name,workers,run)
        outcomes.append({"workers":workers,"exit":run.returncode,"stdout":"","stderr":""})
    result = {"source":src,"sourceBytes":sha(source),"elf":sha(image),"buildID":manifest["buildID"],
              "intermediates":manifest["intermediates"],"runtimeObject":link["runtimeObject"],
              "runtimeSources":link["sources"],"runs":outcomes}
    if name=="guarded-read":
        assert link["callbackIDs"]=={"app.readThree":1}
        result["debugger"] = observe(variant,image)
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant",choices=("base","candidate"))
    parser.add_argument("--existing",action="store_true",help="check an existing ordinary build of this runtime")
    parser.add_argument("--output",type=Path,default=RECEIPT,help="combined results written on the candidate run")
    args = parser.parse_args()
    clients = {}
    for name in CASES:
        clients[name] = client(args.variant,name,args.existing)
        print(args.variant,name,clients[name]["elf"],flush=True)
    (OUT/args.variant/"clients.json").write_bytes(canonical(clients)+b"\n")
    if args.variant=="candidate":
        local_base = OUT/"base/clients.json"
        base = load(local_base) if local_base.is_file() else load(RECEIPT)["base"]
        for name in CASES:
            original, improved = base[name], clients[name]
            assert original["runs"]==improved["runs"] and original["sourceBytes"]==improved["sourceBytes"]
            for leaf,pin in original["intermediates"].items():
                if leaf!="runtime-link.json":
                    assert pin==improved["intermediates"][leaf],(name,leaf)
        report = {"format":"AURA.O4.Clients/1","status":"Accepted","base":base,"candidate":clients}
        args.output.write_bytes(canonical(report)+b"\n")
