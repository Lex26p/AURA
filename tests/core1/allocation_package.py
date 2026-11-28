"""Package accepted R5 products, verify provenance and run the extracted Linux ELFs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from allocation_contracts import CASES, EXAMPLES, HISTORICAL, ROOT

CODE = ROOT / "native/core1-compiler"
PROGRAMS = {name: ROOT/"examples/allocation"/(name+".cj1") for name in EXAMPLES}
PROGRAMS["provider-errors"] = ROOT/"fixtures/core1/r5/provider-errors.cj1"
UNITS = {"core1":"compiler.cj1", "generics":"generic.cj1", "memory":"memory.cj1",
         "allocation":"allocation.cj1"}


def check(condition, context):
    if not condition:
        raise ValueError("package verification failed: "+str(context))


def digest(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()


def canonical(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",",":")).encode()


def check_build_id(manifest, domain):
    fields = {k:v for k,v in manifest.items() if k!="buildID"}
    check(digest(domain+canonical(fields))==manifest["buildID"], "manifest buildID")


def filename(name):
    check(isinstance(name,str) and name not in ("",".","..") and Path(name).name==name
          and "\\" not in name, "invalid manifest file name")
    return name


def verify_sources(directories, hashes):
    for name, expected in hashes.items():
        locations = [d/filename(name) for d in directories if (d/filename(name)).is_file()]
        check(len(locations)==1 and digest(locations[0].read_bytes())==expected,
              f"current source {name} differs from the build")


def compiler_files(compiler):
    binary = compiler.read_bytes()
    manifest_raw = Path(str(compiler)+".manifest.json").read_bytes()
    manifest = json.loads(manifest_raw)
    check(manifest["compilerVersion"]=="R5/1" and digest(binary)==manifest["artifactHash"], "R5 compiler ELF")
    check_build_id(manifest, b"aura:core1-compiler:build:1\0")
    check(set(manifest["inputs"])==set(UNITS.values())|{"transport.c"}, "compiler input set")
    verify_sources([CODE],manifest["inputs"])
    check(manifest["bootstrap"]["artifactHash"]==digest(
        (ROOT/"archive/core0-rc1/evidence/bootstrap/w8.10/aura-stage2").read_bytes()), "Stage 2 image")
    files = {"compiler/core1c":binary, "compiler/core1c.manifest.json":manifest_raw}
    receipts = manifest["unitReceipts"]
    check(receipts.keys()==UNITS.keys(), "four independent Stage 2 units")
    for name, source in UNITS.items():
        receipt = receipts[name]
        pair = {}
        for kind in ("manifest","validation"):
            file = f"{name}.{kind}.json"
            raw = (Path(str(compiler)+".build")/file).read_bytes()
            files["compiler/bootstrap/"+file] = raw
            pair[kind] = json.loads(raw)
            if kind=="manifest":
                check(digest(raw)==receipt["w5Manifest"],file)
        w5, verdict = pair["manifest"],pair["validation"]
        check(receipt["source"]==source and receipt["sourceHash"]==manifest["inputs"][source], name)
        check(w5["buildID"]==receipt["buildID"]==verdict["buildID"] and
              w5["validationID"]==receipt["validationID"]==verdict["validationID"] and
              w5["artifactHash"]==verdict["artifactHash"] and receipt["object"] in w5["objects"].values(), name)
        check(verdict["status"]=="Accepted" and not verdict["reused"] and not verdict["diagnostics"] and
              verdict["compiler"]==manifest["bootstrap"] and verdict["stages"]==receipt["stages"] and
              all(s=="Accepted" for s in verdict["stages"].values()), name)
    return files,manifest


def program_files(name, row, products, compiler):
    source = PROGRAMS[name].read_bytes()
    image = (products/name).read_bytes()
    manifest_raw = (products/(name+".manifest.json")).read_bytes()
    manifest = json.loads(manifest_raw)
    check(row["pass"] is True and row["status"]=="Accepted" and row["compilerExit"]==0
          and row["published"] and not row["diagnostics"], name)
    check(row["sourceHash"]==digest(source) and manifest["sourceHash"]==digest(canonical(json.loads(source))), name)
    check(row["elf"]==digest(image)==manifest["artifactHash"] and row["buildID"]==manifest["buildID"], name)
    check_build_id(manifest,b"aura:core1-program:build:1\0")
    check(manifest["compiler"]=={k:compiler[k] for k in ("artifactHash","buildID","compilerVersion","implementationProfile")}
          and manifest["bootstrap"]==compiler["bootstrap"], name+" producer")
    verify_sources([CODE,ROOT/"tools",ROOT/"manifests"],manifest["hostSources"])
    check(manifest["catalogHashes"].keys()==manifest["catalogs"].keys(),name+" catalogs")
    verify_sources([ROOT/"catalog"],{filename(k)+".json":v for k,v in manifest["catalogHashes"].items()})
    files = {name+"/program":image, name+"/manifest.json":manifest_raw}
    for file, expected in manifest["intermediates"].items():
        raw = (products/(name+".build")/filename(file)).read_bytes()
        check(expected==digest(raw),name+"/"+file)
        files[name+"/ir/"+file] = raw
    link = manifest["allocation"]["runtimeLink"]
    check(json.loads(files[name+"/ir/runtime-link.json"])==link and link["artifactHash"]==row["elf"]
          and link["carrierELF"]==manifest["allocation"]["backendImage"],name+" runtime link")
    check(link["sources"].keys()=={"allocation.c","allocation.h","allocation.ld"},name+" runtime inputs")
    verify_sources([ROOT/"runtime",CODE],link["sources"])
    return files


def write_archive(path, files):
    sums="".join(f"{digest(raw)[7:]}  {name}\n" for name,raw in sorted(files.items())).encode()
    with ZipFile(path,"w") as z:
        for name,raw in sorted({**files,"SHA256SUMS":sums}.items()):
            info=ZipInfo(name, (1980,1,1,0,0,0))
            info.create_system=3
            mode=0o100755 if name=="compiler/core1c" or name.endswith("/program") else 0o100644
            info.external_attr=mode<<16
            z.writestr(info,raw,compress_type=ZIP_DEFLATED,compresslevel=9)


def verify_archive(archive, extracted, files, rows):
    with ZipFile(archive) as z:
        check(len(z.infolist())==len(files)+1 and set(z.namelist())==set(files)|{"SHA256SUMS"}, "ZIP entries")
        for info in z.infolist():
            path=extracted/info.filename
            path.parent.mkdir(parents=True,exist_ok=True)
            raw=z.read(info)
            if info.filename!="SHA256SUMS":
                check(raw==files[info.filename],info.filename)
            path.write_bytes(raw)
            path.chmod((info.external_attr>>16)&0o777)
    subprocess.run(["sha256sum","--quiet","-c","SHA256SUMS"],cwd=extracted,check=True,timeout=30)
    compiler_version=subprocess.check_output([extracted/"compiler/core1c","--version"],timeout=10).decode().strip()
    check(compiler_version=="AURA Core1 Compiler R5/1; implementation Core0 RC1","extracted compiler")
    exits={}
    for name in PROGRAMS:
        r=subprocess.run([extracted/name/"program"],capture_output=True,timeout=15)
        row=rows[name]
        check((r.returncode,r.stdout.hex(),r.stderr.hex())==(row["exit"],row["stdoutHex"],row["stderrHex"])
              and r.returncode==EXAMPLES.get(name,6) and not r.stdout and not r.stderr,name+" extracted ELF")
        exits[name]=r.returncode
    return exits


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,default=ROOT/"build/core1/r5/compiler/core1c")
    parser.add_argument("--products",type=Path,default=ROOT/"build/core1/r5/acceptance")
    parser.add_argument("--report",type=Path,default=ROOT/"evidence/core1/r5-contracts.json")
    parser.add_argument("--output",type=Path,default=ROOT/"evidence/core1/r5-products.zip")
    args=parser.parse_args()
    report=json.loads(args.report.read_bytes())
    files,compiler=compiler_files(args.compiler)
    rows={r["id"]:r for r in report["cases"]}
    required={"runtime",*PROGRAMS,*HISTORICAL,*(r["id"] for r in json.loads(CASES.read_bytes()))}
    check(report["format"]=="AURA.Core1.AllocationContracts/1"
          and report["pass"] is True and all(r["pass"] is True for r in rows.values())
          and report["compiler"]==compiler["artifactHash"] and report["matrix"]==digest(CASES.read_bytes())
          and len(rows)==len(report["cases"]) and rows.keys()==required, "complete acceptance report")
    for name in PROGRAMS:
        files.update(program_files(name,rows[name],args.products,compiler))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=args.output.parent) as stage, TemporaryDirectory() as verify_dir:
        temp=Path(stage)
        archive=temp/"products.zip"
        write_archive(archive,files)
        exits=verify_archive(archive,Path(verify_dir),files,rows)
        sidecar=temp/"compiler.json"
        sidecar.write_bytes(files["compiler/core1c.manifest.json"])
        os.replace(sidecar,args.output.with_name("r5-compiler.manifest.json"))
        os.replace(archive,args.output)
    print(json.dumps({"status":"Accepted","zip":digest(args.output.read_bytes()),
                      "compiler":compiler["artifactHash"],"exits":exits},sort_keys=True))


if __name__=="__main__":
    main()
