"""Build and execute the Core1 R5 acceptance cases on Linux x86-64."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / "fixtures/core1/r5/cases.json"
EXAMPLES = {"buffer":5, "growth":6, "rollback":8, "pool":3, "arena":4, "slices":3, "generics":3}
HISTORICAL = {"core1-r2":"examples/lookup.cj1", "core1-r3":"examples/generics.cj1",
              "r4-slices":"examples/slices.cj1", "core0":"archive/core0-rc1/native/stage2/examples/modules.cj1"}


def sha(path):
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def negative(row, directory):
    if "fixture" in row:
        return CASES.parent / row["fixture"]
    model = load(ROOT / "examples/allocation/buffer.cj1")
    function = model["modules"][0]["functions"][0]
    function["ops"] = [
        {"op":"provider.new","id":"h","kind":"heap","onError":250},
        {"op":"buf.new","id":"b","provider":"h","capacity":2,"alignment":4,"element":"U32","onError":251},
        {"op":"const","id":"zero","type":"U8","value":0},
        {"op":"const","id":"word","type":"U32","value":1},
        {"op":"buf.push","id":"initialized","source":"b","value":"word"},
        *row["ops"]]
    function["ret"] = "zero"
    path = directory / "rejected.cj1"
    path.write_bytes(json.dumps(model,sort_keys=True,separators=(",",":")).encode())
    return path


def runtime_test(directory):
    obj = directory / "allocation.o"
    binary = directory / "runtime-contracts"
    cflags = ["-std=c11","-O2","-Wall","-Wextra","-Werror"]
    subprocess.run(["cc",*cflags,"-ffreestanding","-fno-stack-protector","-fno-pie",
                    "-c",ROOT/"runtime/allocation.c","-o",obj],check=True)
    assert not subprocess.check_output(["nm","-u",obj])
    subprocess.run(["cc",*cflags,"-no-pie",ROOT/"tests/core1/runtime_contracts.c",obj,"-o",binary],check=True)
    run = subprocess.run([binary],capture_output=True,timeout=20)
    return {"id":"runtime","pass":run.returncode==0 and not run.stderr,"exit":run.returncode,
            "stdout":run.stdout.decode(),"stderr":run.stderr.decode(),"executable":sha(binary),"runtimeObject":sha(obj)}


def run_case(name, compiler, directory, row, baseline):
    is_historical = name in HISTORICAL
    if row:
        source = negative(row,directory)
    elif is_historical:
        source = ROOT / HISTORICAL[name]
    elif name == "provider-errors":
        source = ROOT / "fixtures/core1/r5/provider-errors.cj1"
    else:
        source = ROOT / "examples/allocation" / (name+".cj1")
    image = directory / name
    run = subprocess.run(["sh",ROOT/"aura","build",source,"--compiler",compiler,"--output",image],
                         capture_output=True,timeout=420)
    rep = json.loads(run.stdout)
    result = {"id":name,"sourceHash":sha(source),"compilerExit":run.returncode,
              "compilerStderr":run.stderr.decode(),"status":rep["status"],"stage":rep["stage"],
              "lastAccepted":rep.get("lastAccepted"),"published":rep["published"],"diagnostics":rep["diagnostics"]}
    if row:
        result["products"] = [p.name for p in directory.glob(name+"*")]
        diag = rep["diagnostics"]
        result["pass"] = (run.returncode==1 and not run.stderr and rep["status"]=="Rejected"
                          and not rep["published"] and not result["products"] and len(diag)==1
                          and diag[0]["code"]==row["code"] and rep["stage"]==row["stage"]
                          and rep.get("lastAccepted")==row["lastAccepted"] and bool(diag[0].get("detail")))
        return result
    if run.returncode or not rep["published"]:
        result["pass"] = False
        return result
    manifest = load(directory/(name+".manifest.json"))
    app = subprocess.run([image],capture_output=True,timeout=15)
    result.update(elf=sha(image),buildID=manifest["buildID"],exit=app.returncode,
                  stdoutHex=app.stdout.hex(),stderrHex=app.stderr.hex())
    good = (not run.stderr and not app.stderr and result["elf"]==manifest["artifactHash"]==rep["artifactHash"]
            and rep["status"]=="Accepted" and not rep["diagnostics"])
    if is_historical:
        old = baseline["slices" if name=="r4-slices" else name]
        good = good and all(result[key]==old[key] for key in ("elf","exit","stdoutHex"))
    else:
        link = manifest["allocation"]["runtimeLink"]
        ir = directory / (name+".build")
        good = (good and not app.stdout and app.returncode==EXAMPLES.get(name,6)
                and manifest["compiler"]["compilerVersion"]=="R5/1"
                and link==load(ir/"runtime-link.json") and link["artifactHash"]==result["elf"]
                and link["carrierELF"]==manifest["allocation"]["backendImage"]
                and all(sha(ir/file)==h for file,h in manifest["intermediates"].items())
                and link["validation"]["applicationBytes"]>0 and link["validation"]["relocations"]>0
                and link["validation"]["undefinedSymbols"]==[])
        result["runtimeObject"] = link["runtimeObject"]
        result["receiptHash"] = sha(ir/"runtime-link.json")
    result["pass"] = good
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,default=ROOT/"build/core1/r5/compiler/core1c")
    parser.add_argument("--case",action="append",help="one named case; may be repeated")
    parser.add_argument("--output",type=Path,default=ROOT/"build/core1/r5/acceptance")
    parser.add_argument("--report",type=Path)
    args = parser.parse_args()
    rows = {r["id"]:r for r in load(CASES)}
    baseline = {r["id"]:r for r in load(ROOT/"evidence/core1/r4-contracts.json")["cases"]}
    cases = ["runtime",*EXAMPLES,"provider-errors",*rows,*HISTORICAL]
    if args.case and set(args.case)-set(cases):
        parser.error("unknown case")
    args.output.mkdir(parents=True,exist_ok=True)
    results = []
    for name in args.case or cases:
        try:
            if name in rows or name=="runtime":
                with tempfile.TemporaryDirectory(dir=args.output) as tmp:
                    d = Path(tmp)
                    record = (runtime_test(d) if name=="runtime" else
                              run_case(name,args.compiler,d,rows[name],baseline))
            else:
                record = run_case(name,args.compiler,args.output,None,baseline)
        except (OSError,ValueError,KeyError,AssertionError,subprocess.SubprocessError) as exc:
            record = {"id":name,"pass":False,"error":str(exc)}
        results.append(record)
        print(name,"PASS" if record["pass"] else record,flush=True)
    ok = all(r["pass"] for r in results)
    if args.report:
        args.report.parent.mkdir(parents=True,exist_ok=True)
        args.report.write_text(json.dumps({"format":"AURA.Core1.AllocationContracts/1","compiler":sha(args.compiler),
                                        "matrix":sha(CASES),"pass":ok,"cases":results},indent=2,sort_keys=True)+"\n")
    return 0 if ok else 1


if __name__=="__main__":
    raise SystemExit(main())
