"""R4 contracts through the public driver, real compiler and independently run ELF files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT/"fixtures/core1/r4/cases.json"
DEMO = ROOT/"examples/slices.cj1"
PROGRAMS = {
    "slices": ("examples/slices.cj1", 8),
    "generic": ("examples/slice-generics.cj1", 18),
    "recovery": ("examples/slice-recovery.cj1", 125),
    "edges": ("fixtures/core1/r4/split-boundaries.cj1", 42),
    "core1-r2": ("examples/lookup.cj1", 41),
    "core1-r3": ("examples/generics.cj1", 43),
    "core0": ("archive/core0-rc1/native/stage2/examples/modules.cj1", 57),
}
HISTORICAL = {
    "core1-r2":"e8c10f298d6776b8e03093b15694ddd1edc2b1e3b03433b52c2484748522e94e",
    "core1-r3":"26784e256ccd9c9f58341fe918525141afda57e48b682cf3adbd6d0dd1e95974",
    "core0":"39daa95b7d4d61c157cc340ba4517eaf2a7c36c284b04316c5f197ba130fa862",
}
REASON_TEXT = {
    "InvalidSliceRange":"start exceeds the exclusive end",
    "Bounds":"outside its parent",
    "BoundOverflow":"does not fit U32",
    "BorrowConflict":"may overlap",
    "UseAfterEnd":"already ended",
    "SuspendedBorrow":"suspended until all children end",
    "ImmutableWrite":"requires exclusive access",
    "UnfinishedDerivedBorrow":"derived loan is still live",
    "UnfinishedBorrow":"local loan remains live",
    "EscapingBorrow":"cannot escape its owner's region",
    "ElementTypeMismatch":"element type is incompatible",
}


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def save(path, model):
    path.write_bytes(json.dumps(model,sort_keys=True,separators=(",",":")).encode()+b"\n")


def rejected_input(row, directory):
    source = load(ROOT/PROGRAMS["generic"][0]) if row.get("generic") else load(DEMO)
    ops = [{"op":"const","id":"zero","type":"U8","value":0},
           {"op":"array.new","id":"a","element":"U8","values":[10,20,30,40]}]
    if row.get("wideArray"):
        ops.append({"op":"array.new","id":"wideArray","element":"U32","values":[1]})
    app = {"id":"app","types":row.get("types",[]),"functions":[
        {"id":"run","public":True,"params":[],"result":"U8","ops":ops+row["ops"],"ret":row["ret"]}]}
    if row.get("generic"):
        app["imports"] = ["lib"]
        source["modules"] = [app, *(m for m in source["modules"] if m["id"]!="app")]
    else:
        source["modules"] = [app]
    path = directory/(row["id"]+".cj1")
    save(path,source)
    return path


def run_case(name, source, image, compiler, negative=None):
    run = subprocess.run(["sh",ROOT/"aura","build",source,"--output",image,"--compiler",compiler],
                         capture_output=True,timeout=360)
    report = json.loads(run.stdout)
    manifest = Path(str(image)+".manifest.json")
    ir = Path(str(image)+".build")
    result = {"id":name,"sourceHash":sha(source.read_bytes()),"compilerExit":run.returncode,
              "compilerStderrHex":run.stderr.hex(),
              **{key:report.get(key) for key in ("status","stage","lastAccepted","published","diagnostics")}}
    if negative:
        diag = result["diagnostics"] or [{}]
        products = {"elf":image, "manifest":manifest, "ir":ir, "store":Path(str(image)+".artifacts")}
        result["newProducts"] = [k for k,p in products.items() if os.path.lexists(p)]
        detail = diag[0].get("detail") or {}
        expected = {"definition":"app.run","path":["entry"],**negative["detail"]}
        result["pass"] = (run.returncode==1 and not run.stderr and result["status"]=="Rejected"
                          and result["published"] is False and not result["newProducts"]
                          and [d.get("code") for d in diag]==[negative["code"]]
                          and (result["stage"],result["lastAccepted"])==(negative["stage"],negative["lastAccepted"])
                          and isinstance(detail,dict)
                          and REASON_TEXT[negative["code"]] in detail.get("reason","")
                          and all(detail.get(k)==v for k,v in expected.items()))
        return result
    if run.returncode or run.stderr:
        result.update({"pass":False, "stderr":run.stderr.decode(errors="replace")})
        return result
    raw = image.read_bytes()
    receipt = load(manifest)
    app = subprocess.run([image],capture_output=True,timeout=12)
    result.update({"elf":sha(raw),"buildID":receipt["buildID"],"exit":app.returncode,
                   "stdoutHex":app.stdout.hex(),"stderrHex":app.stderr.hex()})
    ok = (raw[:6]==b"\x7fELF\x02\x01" and raw[18:20]==b"\x3e\x00" and
          receipt["artifactHash"]==result["elf"] and app.returncode==PROGRAMS[name][1]
          and app.stdout==(b"9\0" if name=="core0" else b"") and not app.stderr
          and report["published"] is True and report["status"]=="Accepted"
          and report["stage"]=="publish" and report["lastAccepted"]=="publish" and not report["diagnostics"])
    if name in HISTORICAL:
        ok = ok and result["elf"]=="sha256:"+HISTORICAL[name]
    else:
        stages = receipt["backend"]["stages"]
        result["intermediates"] = receipt["intermediates"]
        ok = (ok and bool(receipt["slices"]) and stages and all(v=="Accepted" for v in stages.values())
              and receipt["compiler"]["compilerVersion"]=="R4/1"
              and all(sha((ir/n).read_bytes())==h for n,h in receipt["intermediates"].items()))
    result["pass"] = bool(ok)
    return result


def package(path, work, compiler):
    files = {"compiler/core1c":compiler, "compiler/core1c.manifest.json":Path(str(compiler)+".manifest.json")}
    for name in ("slices","generic","recovery","edges"):
        files[name+"/program"] = work/name
        files[name+"/manifest.json"] = work/(name+".manifest.json")
        for artifact in sorted((work/(name+".build")).iterdir()):
            files[name+"/ir/"+artifact.name] = artifact
    sums = []
    with ZipFile(path,"w") as z:
        for name,p in sorted(files.items()):
            raw = p.read_bytes()
            item = ZipInfo(name,(1980,1,1,0,0,0))
            item.create_system = 3
            mode = 0o100755 if name=="compiler/core1c" or name.endswith("/program") else 0o100644
            item.external_attr = mode<<16
            z.writestr(item,raw,compress_type=ZIP_DEFLATED)
            sums.append(sha(raw)[7:]+"  "+name)
        z.writestr(ZipInfo("SHA256SUMS",(1980,1,1,0,0,0)),("\n".join(sums)+"\n").encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,default=ROOT/"build/core1/r4/compiler/core1c")
    parser.add_argument("--case",action="append")
    parser.add_argument("--evidence",type=Path)
    parser.add_argument("--package",type=Path)
    args = parser.parse_args()
    compiler = args.compiler.absolute()
    negatives = {r["id"]:r for r in load(CASES)}
    names = args.case or [*PROGRAMS,*negatives]
    if set(names)-(PROGRAMS.keys()|negatives.keys()) or (args.case and args.package):
        parser.error("choose known cases; packaging requires a complete run")
    directory = ROOT/"build/core1/r4/contracts"
    directory.mkdir(parents=True,exist_ok=True)
    records = []
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        work = Path(temp)
        for name in names:
            try:
                row = negatives.get(name)
                source = rejected_input(row,work) if row else ROOT/PROGRAMS[name][0]
                result = run_case(name,source,work/name,compiler,row)
            except (OSError,KeyError,ValueError,subprocess.SubprocessError) as exc:
                result = {"id":name,"pass":False,"failure":str(exc)}
            records.append(result)
            print(name,"PASS" if result["pass"] else result,flush=True)
        ok = all(r["pass"] for r in records)
        evidence = {"format":"AURA.Core1.SliceContractRun/1","compilerHash":sha(compiler.read_bytes()),
                    "matrixHash":sha(CASES.read_bytes()),"pass":ok,"cases":records}
        if ok and args.package:
            args.package.parent.mkdir(parents=True,exist_ok=True)
            package(args.package, work, compiler)
            evidence["packageHash"] = sha(args.package.read_bytes())
        if args.evidence:
            args.evidence.parent.mkdir(parents=True,exist_ok=True)
            args.evidence.write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n",encoding="utf8")
    return 0 if ok else 1


if __name__=="__main__":
    raise SystemExit(main())
