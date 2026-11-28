"""Rebuild the accepted Core0 and R2–R5 applications through the R6 CLI."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess

from allocation_contracts import ROOT, EXAMPLES, HISTORICAL, load, sha


def compare(name, source, compiler, directory, baseline):
    image=directory/name
    run=subprocess.run(["sh",ROOT/"aura","build",source,"--compiler",compiler,"--output",image],
                       capture_output=True,timeout=480)
    row={"id":name,"source":str(source.relative_to(ROOT))}
    if run.returncode:
        row.update(error=run.stdout.decode()+run.stderr.decode())
    else:
        exe=subprocess.run([image],capture_output=True,timeout=20)
        row.update(exit=exe.returncode,elf=sha(image),stdoutHex=exe.stdout.hex(),stderrHex=exe.stderr.hex())
    row["pass"]=all(key in row and row[key]==baseline[key] for key in ("exit","elf","stdoutHex","stderrHex"))
    print(name,"PASS" if row["pass"] else row,flush=True)
    return row


def main():
    default=ROOT/"build/core1/r6"
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,default=default/"compiler/core1c")
    parser.add_argument("--output",type=Path,default=default/"historical")
    parser.add_argument("--report",type=Path,default=default/"historical.json")
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    old={r["id"]:r for r in load(ROOT/"evidence/core1/r5-contracts.json")["cases"]}
    sources={name:ROOT/path for name,path in HISTORICAL.items()}
    sources.update({name:ROOT/"examples/allocation"/(name+".cj1") for name in EXAMPLES})
    sources["provider-errors"]=ROOT/"fixtures/core1/r5/provider-errors.cj1"
    def check(item):
        name,source=item
        return compare(name,source,args.compiler,args.output,old[name])
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows=list(pool.map(check,sources.items()))
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(rows,indent=2,sort_keys=True)+"\n")
    return 0 if all(r["pass"] for r in rows) else 1


if __name__=="__main__":
    raise SystemExit(main())
