"""Exercise public R7 CJ1 admission, native ELF execution and the accepted historical profiles."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import tempfile

from allocation_contracts import ROOT, load, sha
from allocation_package import check, check_build_id

OUT = ROOT/"build/core1/r7"
CASES = ROOT/"fixtures/core1/r7"
EXAMPLES = {"rawPointer":2,"foreignABI":3,"linuxFile":6,"deviceMMIO":3,
            "dmaLease":1,"interruptEvent":1,"sectionEntry":37,"integrated":3}
FIXTURES = {"scopedExternal":1,"mixedTasks":15,"machineLayout":8,"foreignSpan":1}
HISTORICAL = {"core0":"archive/core0-rc1/native/stage2/examples/modules.cj1",
              "core1-r2":"examples/lookup.cj1","core1-r3":"examples/generics.cj1",
              "r4-slices":"examples/slices.cj1","buffer":"examples/allocation/buffer.cj1",
              "resume":"examples/concurrency/resume.cj1","fifo":"examples/concurrency/fifo.cj1"}


def build(compiler,source,image):
    run=subprocess.run(["sh",ROOT/"aura","build",source,"--compiler",compiler,"--output",image],
                       capture_output=True,timeout=450)
    if run.stderr:
        raise ValueError(run.stderr.decode()[-2400:])
    verdict=json.loads(run.stdout)
    check(run.returncode==int(verdict["status"]!="Accepted"),"build exit status")
    return verdict


def execute(image):
    with tempfile.TemporaryDirectory() as run_dir:
        result=subprocess.run([image],cwd=run_dir,capture_output=True,timeout=20)
        files={p.name:p.read_bytes().hex() for p in Path(run_dir).iterdir() if p.is_file()}
        return {"exit":result.returncode,"stdoutHex":result.stdout.hex(),"stderrHex":result.stderr.hex(),
                "createdFiles":files}


def program(name,compiler,out,history=False):
    source=(ROOT/HISTORICAL[name] if history else
            (ROOT/"examples/system" if name in EXAMPLES else CASES)/(name+".cj1"))
    image=out/name
    v=build(compiler,source,image)
    check(v["published"] and not v["diagnostics"] and v["stage"]=="publish",v)
    m=load(Path(str(image)+".manifest.json"))
    result=execute(image)
    check(sha(image)==m["artifactHash"]==v["artifactHash"],name+" ELF")
    row={"id":name,"source":str(source.relative_to(ROOT)),"sourceHash":sha(source),"elf":sha(image),
         "buildID":v["buildID"],"published":True,**result}
    if history:
        baseline=load(ROOT/"evidence/core1/r6-contracts.json")
        previous=next((r for r in baseline["historical"] if r["id"]==name),None)
        if previous is None:
            previous=next(r for r in baseline["cases"] if r["id"]==name)
            previous={**previous,**previous["runs"][0]}
        row["pass"]=all(row[k]==previous[k] for k in ("elf","exit","stdoutHex","stderrHex")) and not row["createdFiles"]
        return row
    ir=Path(str(image)+".build")
    link=load(ir/"runtime-link.json")
    check_build_id(m,b"aura:core1-program:build:1\0")
    check(link==m["system"]["runtimeLink"] and m["compiler"]["artifactHash"]==sha(compiler)
          and link["artifactHash"]==row["elf"] and m["backend"]["buildID"]==link["carrierBuildID"],"link identity")
    check(all(sha(ir/k)==h for k,h in m["intermediates"].items()),"IR hashes")
    expected={**EXAMPLES,**FIXTURES}[name]
    row.update(expected=expected,linkReceipt=sha(ir/"runtime-link.json"),linkedBytes=link["validation"]["applicationBytes"])
    row["pass"]=(result["exit"]==expected and not result["stdoutHex"] and not result["stderrHex"]
                 and result["createdFiles"]==({"r7.dat":"41"} if name=="linuxFile" else {}))
    return row


def negative(row,compiler,out):
    source=ROOT/"examples/system"/(row["source"]+".cj1")
    model=load(source)
    for change in row["edits"]:
        parent=model
        for key in change["path"][:-1]:
            parent=parent[key]
        key=change["path"][-1]
        if change["edit"]=="insert":
            parent.insert(key,change["value"])
        else:
            parent[key]=change["value"]
    with tempfile.TemporaryDirectory(dir=out) as scratch:
        tmp=Path(scratch)
        src=tmp/"input.cj1"
        src.write_text(json.dumps(model,sort_keys=True,separators=(",",":")))
        v=build(compiler,src,tmp/"image")
        products=[p.name for p in tmp.glob("image*")]
        ok=(v["status"]=="Rejected" and v["published"] is False and not products and
            [d["code"] for d in v["diagnostics"]]==[row["code"]] and v["stage"]==row["stage"]
            and v["lastAccepted"]==row["lastAccepted"])
        return {"id":row["id"],"sourceHash":sha(src),"products":products,"pass":ok,
                **{k:v.get(k) for k in ("diagnostics","stage","lastAccepted","published","status")}}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,default=OUT/"compiler/core1c")
    parser.add_argument("--output",type=Path,default=OUT/"acceptance")
    parser.add_argument("--report",type=Path)
    parser.add_argument("--case",action="append")
    parser.add_argument("--historical",action="store_true")
    parser.add_argument("--jobs",type=int,choices=range(1,5),default=2)
    args=parser.parse_args()
    args.output=args.output.resolve()
    args.output.mkdir(exist_ok=True,parents=True)
    rows={r["id"]:r for r in load(CASES/"negative.json")}
    names=list(HISTORICAL) if args.historical else [*EXAMPLES,*FIXTURES,*rows]
    if args.case and set(args.case)-set(names):
        parser.error("unknown case")
    def one(name):
        try:
            row=(negative(rows[name],args.compiler,args.output) if name in rows else
                 program(name,args.compiler,args.output,args.historical))
        except (OSError,ValueError,KeyError,AssertionError,subprocess.SubprocessError) as e:
            row={"id":name,"pass":False,"error":str(e)}
        print(name,"PASS" if row["pass"] else row,flush=True)
        return row
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results=list(pool.map(one,args.case or names))
    ok=all(r["pass"] for r in results)
    if args.report:
        args.report.write_text(json.dumps({"compiler":sha(args.compiler),"pass":ok,"cases":results},
                                         sort_keys=True,indent=2)+"\n")
    return int(not ok)


if __name__=="__main__":
    raise SystemExit(main())
