"""Seal the four checked R14 products and run each independent extracted ELF."""
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from jsonschema import Draft202012Validator
from allocation_contracts import ROOT, load, sha
from allocation_package import canonical, check_build_id, digest, verify_sources, write_archive
from r14_elf import assemble, run_loader
from r14_machine import words


EVIDENCE=ROOT/"evidence/core1"
OUTPUT=ROOT/"build/core1/r14"
BASELINE="9d5344c7b3279224737f19d117feb3e3161f0c21"
PRODUCTS={
    "elf":("elf64-loader","examples/elf64-loader/project.cj1"),
    "abi":("abi/program","examples/system-machine/bridge.cj1"),
    "machine":("machine-interface","examples/system-machine/instructions.cj1"),
    "startup":("freestanding","examples/system-machine/freestanding.cj1"),
}


def validate_build(name,target,source,validator,files):
    image=OUTPUT/target
    project=ROOT/source
    ir=Path(str(image)+".build")
    manifest_path=Path(str(image)+".manifest.json")
    manifest=load(manifest_path)
    check_build_id(manifest,b"aura:core1-program:build:1\0")
    predecessor=EVIDENCE/"r13-build-manifest.json"
    assert manifest["hostProfile"]["release"]=="R14/1" and manifest["hostProfile"]["previous"]=="R13/1"
    assert manifest["hostProfile"]["acceptedReleaseManifest"]==sha(predecessor)
    assert manifest["compiler"]==load(predecessor)["producer"]
    verify_sources([ROOT/"native/core1-compiler",ROOT/"tools",ROOT/"archive/core0-rc1/w5",ROOT/"manifests"],
                   manifest["hostSources"])
    verify_sources([ROOT/"catalog"],{k+".json":v for k,v in manifest["catalogHashes"].items()})
    for key,pin in manifest["sourceFiles"].items():
        path=project if key=="project" else project.parent/key
        assert sha(path)==pin
        files[path.relative_to(ROOT).as_posix()]=path.read_bytes()
    model=load(project)
    resolved={**model,"modules":[load(project.parent/m["source"]) if "source" in m else m for m in model["modules"]]}
    validator.validate(model)
    validator.validate(resolved)
    assert canonical(resolved)==(ir/"resolved.cj1").read_bytes()
    assert sha(ir/"resolved.cj1")==manifest["sourceHash"]
    assert load(ir/"semantic-plan.json")["machineModel"]==1
    link=load(ir/"runtime-link.json")
    verify_sources([ROOT/"runtime",ROOT/"native/core1-compiler"],link["sources"])
    verify_sources([ir],link["objectHashes"])
    assert link["validation"]["undefinedSymbols"]==[]
    assert link["artifactHash"]==manifest["artifactHash"]==sha(image)
    for artifact,pin in manifest["intermediates"].items():
        path=ir/artifact
        assert sha(path)==pin
        files[f"{name}/build/{artifact}"]=path.read_bytes()
    receipt=EVIDENCE/f"r14-{name}.json"
    qual=load(receipt)
    assert qual["status"]=="Accepted" and qual["elf"]==sha(image)
    assert qual["test"]==sha(ROOT/"tests/core1"/f"r14_{name}.py")
    if "buildID" in qual:
        assert qual["buildID"]==manifest["buildID"]
    if name=="elf":
        assert qual["inputArchive"]==sha(EVIDENCE/"r14-elf-inputs.zip")
    files[f"{name}/program"]=image.read_bytes()
    files[f"{name}/manifest.json"]=manifest_path.read_bytes()
    if name=="abi":
        assert sha(OUTPUT/"abi/provider.json")==qual["ownerManifest"]==link["declaration"]
        assert sha(ir/"machine-foreign.o")==qual["foreignObject"]==link["provider"]
        files["abi/provider.json"]=(OUTPUT/"abi/provider.json").read_bytes()
        files["abi/provider.o"]=(ir/"machine-foreign.o").read_bytes()
        for filename,pin in qual["foreignSources"].items():
            path=project.parent/filename
            assert sha(path)==pin
            files[path.relative_to(ROOT).as_posix()]=path.read_bytes()
    return {"elf":sha(image),"buildID":manifest["buildID"],"manifest":sha(manifest_path),
            "qualification":sha(receipt),"sources":manifest["sourceFiles"]}


def sample(name,image,work):
    if name=="elf":
        obj=assemble(work,"archived-minimal",".text\n.byte 42\n")
        return run_loader(image,work,obj.read_bytes())
    if name=="machine":
        got=words(image,0)
        want=load(EVIDENCE/"r14-machine.json")["native"]
        assert got[8:16]==want["mmioReadback"] and got[16:]==want["dmaAndInterrupt"]
        return {"exit":0,"words":len(got),"mmio":got[8:16]}
    expected=(load(EVIDENCE/"r14-abi.json")["runs"]["0"]["words"] if name=="abi"
              else load(EVIDENCE/"r14-startup.json")["linux"]["startup"])
    p=subprocess.run([image],cwd=work,input=struct.pack("<Q",0) if name=="abi" else b"",
                     capture_output=True,timeout=30)
    got=[n for n, in struct.iter_unpack("<Q",p.stdout)]
    assert p.returncode==0 and not p.stderr and got==expected,(name,p.returncode,got)
    return {"exit":p.returncode,"words":got}


def main():
    schema=ROOT/"schemas/core1.json"
    model=load(schema)
    Draft202012Validator.check_schema(model)
    validator=Draft202012Validator(model)
    files={}
    builds={name:validate_build(name,target,src,validator,files) for name,(target,src) in PRODUCTS.items()}
    old=load(ROOT/"examples/memory-regions/project.cj1")
    validator.validate(old)
    altered=load(ROOT/"examples/system-machine/freestanding.cj1")
    altered["project"]=old["project"]
    assert not validator.is_valid(altered)
    compatibility=load(EVIDENCE/"r14-compatibility.json")
    assert compatibility["status"]=="Accepted" and compatibility["r13ELF"]==load(EVIDENCE/"r13-build-manifest.json")["elf"]
    assert compatibility["test"]==sha(ROOT/"tests/core1/r14_compatibility.py")
    with TemporaryDirectory(dir=EVIDENCE) as tmp, TemporaryDirectory() as tmp_run:
        work=Path(tmp_run)
        archive=Path(tmp)/"r14-products.zip"
        write_archive(archive,files)
        with ZipFile(archive) as z:
            assert z.testzip() is None and set(z.namelist())==set(files)|{"SHA256SUMS"}
            assert z.read("SHA256SUMS").decode().splitlines()==[digest(z.read(n))[7:]+"  "+n for n in sorted(files)]
            for name in builds:
                path=work/name
                item=z.getinfo(f"{name}/program")
                path.write_bytes(z.read(item))
                path.chmod((item.external_attr>>16)&0o777)
                assert sha(path)==builds[name]["elf"]
                builds[name]["archivedRun"]=sample(name,path,work)
        receipt={"format":"AURA.Core1.SystemMachineQualification/1","status":"Accepted","baseline":BASELINE,
                 "target":"linux-sysv-amd64.aura-core1/1","release":"R14/1","products":builds,
                 "schema":sha(schema),"archive":sha(archive),"predecessor":sha(EVIDENCE/"r13-build-manifest.json"),
                 "compatibility":sha(EVIDENCE/"r14-compatibility.json")}
        record=Path(tmp)/"r14-build-manifest.json"
        record.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        os.replace(archive,EVIDENCE/archive.name)
        os.replace(record,EVIDENCE/record.name)
    print("Accepted four extracted R14 products",receipt["archive"])


if __name__=="__main__":
    main()
