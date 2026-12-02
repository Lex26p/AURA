"""Verify legacy routing and rebuild the pre-flow and wide-flow entry points touched by R11."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import struct
import subprocess

from allocation_contracts import ROOT,load,sha
from system_contract_tests import build,execute


def main():
    evidence=ROOT/"evidence/core1"
    out=ROOT/"build/core1/r11/compatibility"
    compiler=ROOT/"build/core1/r9/compiler/core1c"
    out.mkdir(parents=True,exist_ok=True)
    controls=load(evidence/"r10-history.json")["cases"]
    sources=[r["source"] for r in controls]+["examples/flow/search.cj1","examples/ownership/container.cj1",
                                            "examples/hardening/wideSizes.cj1","examples/hardening/ownership.cj1"]
    def inspect(source):
        run=subprocess.run(["sh",ROOT/"aura","inspect",ROOT/source],capture_output=True,check=True)
        row=json.loads(run.stdout)
        assert row["status"]=="Accepted" and not run.stderr
        return {"source":source,"profile":row["profile"],"sourceHash":sha(ROOT/source)}
    with ThreadPoolExecutor(max_workers=2) as pool:
        rows=list(pool.map(inspect,sources))
    control=next(row for row in controls if row["id"]=="core1-r2")
    image=out/"lookup"
    wide=out/"wideSizes"
    with ThreadPoolExecutor(max_workers=2) as pool:
        old=pool.submit(build,compiler,ROOT/control["source"],image)
        recent=pool.submit(build,compiler,ROOT/"examples/hardening/wideSizes.cj1",wide)
        assert old.result()["published"] and recent.result()["published"]
    lookup=execute(image)
    assert lookup==control["observed"]
    wide_runs=[]
    for r in load(evidence/"r10-sizes.json")["wideArithmetic"]:
        data=struct.pack("<IQ",17,int(r["input"]))
        p=subprocess.run([wide],input=data,capture_output=True,timeout=15)
        assert (p.returncode,p.stdout.hex(),p.stderr)==(r["exit"],r["stdout"],b"")
        wide_runs.append(r)
    result={"status":"Accepted","inspections":rows,"lookup":{"observed":lookup,"elf":sha(image)},
            "wideSizes":{"runs":wide_runs,"elf":sha(wide)}}
    (evidence/"r11-compatibility.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted",len(rows),"legacy inspections and two rebuilt ELF")


if __name__=="__main__":
    main()
