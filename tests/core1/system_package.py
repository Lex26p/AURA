"""Seal R7: reproduce object bytes and final links, then extract and run the release."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_package import canonical, check, check_build_id, digest, filename, verify_sources, write_archive
from concurrency_package import bootstrap, CODE, ROOT, PROGRAM_DOMAIN, COMPILER_DOMAIN, verify_w5
from system_contract_tests import CASES, EXAMPLES, FIXTURES, HISTORICAL, OUT, execute
from system_link import link
from w5.units import units
from w5.support import AS_ARGS

EVIDENCE=ROOT/"evidence/core1"


def read(path):
    return json.loads(path.read_bytes())


def compiler_files(image):
    manifest=Path(str(image)+".manifest.json").read_bytes()
    m=json.loads(manifest)
    files={"compiler/core1c":image.read_bytes(),"compiler/core1c.manifest.json":manifest}
    check_build_id(m,COMPILER_DOMAIN)
    check(m["compilerVersion"]=="R7/1" and m["artifactHash"]==digest(files["compiler/core1c"]) and
          m["bootstrap"]==bootstrap.compiler_release(bootstrap.STAGE2) and
          m["inputs"].keys()=={p.name for p in bootstrap.sources()},"compiler inputs")
    verify_sources([CODE],m["inputs"])
    prev=read(bootstrap.R6_MANIFEST)
    check_build_id(prev,COMPILER_DOMAIN)
    check(digest(bootstrap.R6_PACKAGE.read_bytes())==bootstrap.R6_PACKAGE_SHA and
          digest(bootstrap.R6_HOST.read_bytes())==bootstrap.R6_HOST_SHA,"R6 sealed inputs")
    with ZipFile(bootstrap.R6_PACKAGE) as z:
        check(z.read("compiler/core1c.manifest.json")==bootstrap.R6_MANIFEST.read_bytes() and
              digest(z.read("compiler/core1c"))==prev["artifactHash"]==bootstrap.R6_IMAGE,"R6 release image")
    check(m["producer"]=={"compilerVersion":"R6/1","buildID":bootstrap.R6_BUILD,"artifactHash":bootstrap.R6_IMAGE,
          "hostArchive":bootstrap.R6_HOST_SHA,"releasePackage":bootstrap.R6_PACKAGE_SHA} and
          prev["buildID"]==bootstrap.R6_BUILD,"parent identity")
    directory=Path(str(image)+".build")
    def member(name):
        raw=(directory/name).read_bytes()
        files["compiler/bootstrap/"+name]=raw
        return raw
    receipts=m["unitReceipts"]
    check(receipts.keys()=={u for u,_,_ in bootstrap.UNITS}|{"tasks","system"},"compiler unit set")
    for name,source,_ in bootstrap.UNITS:
        raw=member(name+".manifest.json")
        physical=json.loads(raw)
        verdict=json.loads(member(name+".validation.json"))
        rec=receipts[name]
        verify_w5(physical)
        check(rec["w5Manifest"]==digest(raw) and rec["sourceHash"]==m["inputs"][source.name] and
              rec["source"]==source.name and rec["object"]==prev["unitReceipts"][name]["object"] and
              rec["object"] in physical["objects"].values() and
              verdict["status"]=="Accepted" and not verdict["diagnostics"] and not verdict["reused"] and
              verdict["artifactHash"]==physical["artifactHash"] and
              verdict["buildID"]==rec["buildID"]==physical["buildID"] and
              verdict["validationID"]==rec["validationID"]==physical["validationID"] and
              verdict["compiler"]==physical["components"]["stage2"]==m["bootstrap"] and
              all(v=="Accepted" for v in verdict["stages"].values()),"inherited unit "+name)
    with ZipFile(bootstrap.R6_HOST) as z:
        for name,source in (("tasks",bootstrap.POLICY),("system",bootstrap.SYSTEM)):
            raw=member(name+".manifest.json")
            policy=json.loads(raw)
            verdict=json.loads(member(name+".validation.json"))
            physical=json.loads(member(name+".backend.json"))
            sir=member(name+".sir")
            rec=receipts[name]
            check_build_id(policy,PROGRAM_DOMAIN)
            verify_w5(physical)
            check(physical["buildID"]==rec["backendBuildID"]==policy["backend"]["buildID"] and
                  physical["validationID"]==policy["backend"]["validationID"] and
                  policy["sourceHash"]==digest(canonical(read(source))) and rec["source"]==source.name and
                  rec["sourceHash"]==m["inputs"][source.name] and policy["intermediates"]["module.sir"]==digest(sir)
                  and digest(raw)==rec["r6ProgramManifest"] and policy["buildID"]==rec["r6ProgramBuildID"]==verdict["buildID"]
                  and policy["compiler"]["buildID"]==rec["producerBuildID"]==prev["buildID"] and
                  policy["compiler"]["artifactHash"]==prev["artifactHash"] and verdict["published"] and
                  verdict["status"]=="Accepted" and verdict["diagnostics"]==[] and
                  verdict["artifactHash"]==physical["artifactHash"]==policy["artifactHash"] and
                  rec["object"] in physical["objects"].values(),"R6-produced "+name)
            if name=="tasks":
                check(rec["object"]==prev["unitReceipts"]["tasks"]["object"],"inherited task object")
            for key,expected in policy["hostSources"].items():
                paths=[p for p in z.namelist() if Path(p).name==filename(key)]
                check(len(paths)==1 and digest(z.read(paths[0]))==expected,"R6 driver "+key)
    return files,m


def restore_objects(work,ir,backend):
    mir=read(ir/"module.mir")
    parts=units((ir/"module.s").read_text(encoding="utf8"),mir)
    start=(bootstrap.ARCHIVE/"w5/start.s.in").read_text(encoding="utf8")
    sources={"start":start.replace("@BUILD@",backend["buildID"][7:]).replace("@ENTRY@",backend["entrySymbol"])}
    for i,(owner,assembly) in enumerate(parts):
        name=f"unit{i:04d}"
        check(backend["units"][name]==owner,name+" owner")
        sources[name]=assembly
    check({k+".o" for k in sources}==backend["objects"].keys(),"object set")
    check(AS_ARGS==backend["assemblerFlags"],"approved GNU as options")
    for name,source in sources.items():
        asm=work/(name+".s")
        asm.write_bytes(source.encode("utf8"))
        obj=work/(name+".o")
        subprocess.run(["as",*AS_ARGS,"-o",obj.name,asm.name],cwd=work,capture_output=True,check=True,timeout=60)
        check(digest(obj.read_bytes())==backend["objects"][obj.name],"materialized "+obj.name)


def program_files(name,product,row,compiler,work):
    directory=Path(str(product)+".build")
    source=(ROOT/"examples/system"/(name+".cj1")).read_bytes()
    image=product.read_bytes()
    raw=Path(str(product)+".manifest.json").read_bytes()
    m=json.loads(raw)
    check_build_id(m,PROGRAM_DOMAIN)
    check(row["pass"] and row["published"] and row["expected"]==row["exit"]==EXAMPLES[name] and
          row["sourceHash"]==digest(source) and m["sourceHash"]==digest(canonical(json.loads(source))) and
          row["elf"]==m["artifactHash"]==digest(image) and row["buildID"]==m["buildID"] and
          m["bootstrap"]==compiler["bootstrap"] and m["system"]["producer"]==compiler["producer"] and
          m["compiler"]=={k:compiler[k] for k in ("artifactHash","buildID","compilerVersion","implementationProfile")},
          name+" manifest identity")
    verify_sources([CODE,ROOT/"manifests",ROOT/"tools"],m["hostSources"])
    check(m["catalogs"].keys()==m["catalogHashes"].keys(),name+" catalog set")
    verify_sources([ROOT/"catalog"],{filename(k)+".json":v for k,v in m["catalogHashes"].items()})
    files={"program":image,"manifest.json":raw,"source.cj1":source}
    for key,expected in m["intermediates"].items():
        data=(directory/filename(key)).read_bytes()
        check(digest(data)==expected,name+"/"+key)
        files["ir/"+key]=data
    backend=read(directory/"backend.manifest.json")
    verify_w5(backend)
    sealed=read(directory/"runtime-link.json")
    check(sealed==m["system"]["runtimeLink"] and sealed["carrierBuildID"]==backend["buildID"]==m["backend"]["buildID"]
          and sealed["objectHashes"]==backend["objects"] and sealed["carrierELF"]==backend["artifactHash"] and
          sealed["artifactHash"]==row["elf"] and m["intermediates"]["runtime-link.json"]==row["linkReceipt"] and
          not sealed["validation"]["undefinedSymbols"] and sealed["validation"]["applicationBytes"]>0 and
          sealed["validation"]["relocations"]>0,name+" W5 and system validation")
    verify_sources([CODE,ROOT/"runtime"],sealed["sources"])
    work.mkdir()
    restore_objects(work,directory,backend)
    # Reapply the admitted relocations and validate the linked application bytes,
    # system components, entry, ELF mappings and owner script with the release tools.
    rebuilt,receipt=link(work,work,backend,json.loads(source),read(directory/"module.sir"))
    check(receipt==sealed and rebuilt.read_bytes()==image,name+" exact reproduction of final ELF/receipt")
    return {"examples/"+name+"/"+key:data for key,data in files.items()}


def replay(archive,dest,files,rows):
    with ZipFile(archive) as z:
        check(len(z.infolist())==len(files)+1 and set(z.namelist())==files.keys()|{"SHA256SUMS"},"package entries")
        for item in z.infolist():
            path=dest/item.filename
            path.parent.mkdir(parents=True,exist_ok=True)
            data=z.read(item)
            if item.filename!="SHA256SUMS":
                check(files[item.filename]==data,item.filename)
            path.write_bytes(data)
            path.chmod((item.external_attr>>16)&0o777)
    subprocess.run(["sha256sum","--quiet","-c","SHA256SUMS"],check=True,cwd=dest,timeout=30)
    version=subprocess.check_output([dest/"compiler/core1c","--version"],text=True,timeout=10).strip()
    check(version=="AURA Core1 Compiler R7/1; producer Core1 R6/1","extracted compiler")
    exits={}
    for name,expected in EXAMPLES.items():
        observed=execute(dest/"examples"/name/"program")
        check(observed=={k:rows[name][k] for k in observed} and observed["exit"]==expected and
              not observed["stdoutHex"] and not observed["stderrHex"] and
              observed["createdFiles"]==({"r7.dat":"41"} if name=="linuxFile" else {}),name+" extracted execution")
        exits[name]=observed["exit"]
    return exits


def publish(archive,manifest,output):
    directory=os.open(output.parent,os.O_RDONLY)
    sidecar=output.with_name("r7-compiler.manifest.json")
    backup=archive.parent/"previous-compiler.json"
    try:
        fcntl.flock(directory,fcntl.LOCK_EX)
        if sidecar.exists():
            shutil.copyfile(sidecar,backup)
        os.replace(manifest,sidecar)
        try:
            os.replace(archive,output)
        except OSError:
            if backup.exists():
                os.replace(backup,sidecar)
            else:
                sidecar.unlink()
            raise
    finally:
        os.close(directory)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,default=OUT/"compiler/core1c")
    parser.add_argument("--products",type=Path,default=OUT/"acceptance")
    parser.add_argument("--report",type=Path,default=EVIDENCE/"r7-contracts.json")
    parser.add_argument("--output",type=Path,default=EVIDENCE/"r7-products.zip")
    args=parser.parse_args()
    report=read(args.report)
    check(report["format"]=="AURA.Core1.SystemContracts/1" and report["pass"] is True and
          {"native","layout","ffi","policy","schema","historical"}<=report.keys(),"complete R7 acceptance")
    rows={r["id"]:r for r in report["cases"]}
    required=set(EXAMPLES)|set(FIXTURES)|{r["id"] for r in read(CASES/"negative.json")}
    check(required==rows.keys() and len(rows)==len(report["cases"]) and all(r["pass"] is True for r in rows.values()),
          "case coverage")
    files,compiler=compiler_files(args.compiler)
    check(report["compiler"]==compiler["artifactHash"] and report["buildID"]==compiler["buildID"],"report compiler")
    check({r["id"] for r in report["historical"]}==set(HISTORICAL) and
          all(r["pass"] is True for r in report["historical"]),"historical coverage")
    check(report["native"]["pass"] is True and report["native"]["sanitizers"]["exit"]==0 and
          report["ffi"]["status"]=="Accepted" and report["layout"]["pass"] is True and
          report["layout"]["bareMetalBoot"]=="Unknown" and all(report["schema"].values()) and
          report["policy"]["malformedExit"]==64,"system profile evidence")
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=args.output.parent) as writers,TemporaryDirectory() as builds,TemporaryDirectory() as extracted:
        stage=Path(writers)
        for name in EXAMPLES:
            files.update(program_files(name,args.products/name,rows[name],compiler,Path(builds)/name))
        archive=stage/"release.zip"
        write_archive(archive,files)
        exits=replay(archive,Path(extracted),files,rows)
        manifest=stage/"compiler.json"
        manifest.write_bytes(files["compiler/core1c.manifest.json"])
        publish(archive,manifest,args.output)
    print(json.dumps({"status":"Accepted","zip":digest(args.output.read_bytes()),"exits":exits},sort_keys=True))


if __name__=="__main__":
    main()
