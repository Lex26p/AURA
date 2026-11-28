"""Compile R6 CJ1 through the public driver and run actual Linux ELF products."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import tempfile

from allocation_contracts import ROOT, load, sha

EXAMPLES = {"workers":38, "moveBuffer":1, "allResults":18, "resume":14,
            "cancel":1, "fifo":4, "mutex":3, "genericMessages":39}
FIXTURES = {"sharedReaders":2, "sumCapture":37, "rollback":2, "closedSend":2,
            "bufferRoundTrip":2, "workerBufChannel":1}
CASES = ROOT/"fixtures/core1/r6"
DEFAULT = ROOT/"build/core1/r6"


def program(name, output, compiler):
    source = (ROOT/"examples/concurrency" if name in EXAMPLES else CASES)/(name+".cj1")
    image = output/name
    run = subprocess.run(["sh",ROOT/"aura","build",source,"--output",image,"--compiler",compiler],
                         capture_output=True,timeout=420)
    if run.returncode or run.stderr:
        raise ValueError((run.stderr or run.stdout).decode()[:2200])
    verdict = json.loads(run.stdout)
    manifest = load(Path(str(image)+".manifest.json"))
    ir = Path(str(image)+".build")
    link = load(ir/"runtime-link.json")
    assert (verdict["published"] and not verdict["diagnostics"] and verdict["status"]=="Accepted"
            and verdict["artifactHash"]==sha(image)==link["artifactHash"]==manifest["artifactHash"]
            and manifest["concurrency"]["runtimeLink"]==sha(ir/"runtime-link.json")
            and manifest["allocation"]["runtimeLink"]==link and manifest["compiler"]["artifactHash"]==sha(compiler)
            and all(sha(ir/key)==value for key,value in manifest["intermediates"].items())
            and link["validation"]["applicationBytes"]>0 and link["validation"]["relocations"]>0
            and not link["validation"]["undefinedSymbols"])
    exits = []
    expected = {**EXAMPLES,**FIXTURES}[name]
    for workers in (1,2):
        env = {**os.environ,"AURA_WORKERS":str(workers)}
        proc = subprocess.run([image],capture_output=True,env=env,timeout=15)
        exits.append(dict(workers=workers,exit=proc.returncode,stdoutHex=proc.stdout.hex(),stderrHex=proc.stderr.hex()))
    return dict(id=name,sourceHash=sha(source),elf=sha(image),buildID=manifest["buildID"],
                runtimeObject=link["runtimeObject"],receipt=sha(ir/"runtime-link.json"),runs=exits,
                expected=expected,published=True,status="Accepted",
                **{"pass":all(r["exit"]==expected and not r["stdoutHex"] and not r["stderrHex"] for r in exits)})


def negative(row,output,compiler):
    model=load((ROOT/"examples/concurrency" if row["source"] in EXAMPLES else CASES)/(row["source"]+".cj1"))
    # JSON paths make each counterexample an explicit change to a runnable program.
    for edit in row["edits"]:
        obj=model
        for key in edit["path"][:-1]:
            obj=obj[key]
        key=edit["path"][-1]
        if edit["action"]=="insert":
            obj.insert(key,edit["value"])
        elif edit["action"]=="remove":
            del obj[key]
        else:
            obj[key]=edit["value"]
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        target=Path(tmp)/"image"
        source=Path(tmp)/"input.cj1"
        source.write_text(json.dumps(model,separators=(",",":"),sort_keys=True))
        run=subprocess.run(["sh",ROOT/"aura","build",source,"--output",target,"--compiler",compiler],
                           capture_output=True,timeout=60)
        if run.stderr:
            raise ValueError(run.stderr.decode())
        v=json.loads(run.stdout)
        good=(run.returncode==1 and v["status"]=="Rejected" and not v["published"] and not list(Path(tmp).glob("image*"))
              and len(v["diagnostics"])==1 and v["diagnostics"][0]["code"]==row["code"]
              and v["stage"]==row["stage"] and v["lastAccepted"]==row["lastAccepted"])
        return dict(id=row["id"],sourceHash=sha(source),status=v["status"],published=v["published"],stage=v["stage"],
                    lastAccepted=v["lastAccepted"],diagnostics=v["diagnostics"],**{"pass":good})


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,default=DEFAULT/"acceptance")
    parser.add_argument("--compiler",type=Path,default=DEFAULT/"compiler/core1c")
    parser.add_argument("--case",action="append")
    parser.add_argument("--report",type=Path)
    parser.add_argument("--jobs",type=int,choices=range(1,5),default=2)
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    rows={r["id"]:r for r in load(CASES/"negative.json")}
    names=[*EXAMPLES,*FIXTURES,*rows]
    if args.case and set(args.case)-set(names):
        parser.error("unknown case")
    def execute(name):
        try:
            result=(negative(rows[name],args.output,args.compiler) if name in rows else program(name,args.output,args.compiler))
        except (OSError,ValueError,KeyError,AssertionError,subprocess.SubprocessError) as error:
            result={"id":name,"pass":False,"error":repr(error)}
        print(name,"PASS" if result["pass"] else result,flush=True)
        return result
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results=list(pool.map(execute,args.case or names))
    ok=all(r["pass"] for r in results)
    if args.report:
        args.report.write_text(json.dumps(dict(compiler=sha(args.compiler),cases=results,**{"pass":ok}),
                                         sort_keys=True,indent=2)+"\n")
    return int(not ok)


if __name__=="__main__":
    raise SystemExit(main())
