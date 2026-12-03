"""Verify the public builds, seal the inputs and run three extracted native ELFs."""
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from jsonschema import Draft202012Validator
from allocation_contracts import ROOT, load, sha
from allocation_package import check_build_id, digest, verify_sources, write_archive
from r15_scheduler import qualify_archive


EVIDENCE = ROOT/"evidence/core1"
OUTPUT = ROOT/"build/core1/r15"
BASELINE = "7a580206623aaa39c6bfc1c3a515db2b6400f3fc"
TARGETS = {
    "scheduler": ("scheduler","examples/process-scheduler/project.cj1"),
    "ownership": ("ownership/program","examples/execution-ownership/project.cj1"),
    "atomics": ("atomics/publication","examples/concurrency/atomic-places.cj1"),
}


def verify(name, binary, source, validator, files):
    image, project = OUTPUT/binary, ROOT/source
    buildpath = Path(str(image)+".manifest.json")
    ir = Path(str(image)+".build")
    manifest = load(buildpath)
    check_build_id(manifest,b"aura:core1-program:build:1\0")
    previous = EVIDENCE/"r14-build-manifest.json"
    profile = manifest["hostProfile"]
    assert profile["release"]=="R15/1" and profile["previous"]=="R14/1" and profile["acceptedReleaseManifest"]==sha(previous)
    verify_sources([ROOT/"native/core1-compiler",ROOT/"tools",ROOT/"archive/core0-rc1/w5",ROOT/"manifests"],
                   manifest["hostSources"])
    verify_sources([ROOT/"catalog"],{k+".json":v for k,v in manifest["catalogHashes"].items()})
    for k,v in manifest["sourceFiles"].items():
        p = project if k=="project" else project.parent/k
        assert sha(p)==v
        files[p.relative_to(ROOT).as_posix()]=p.read_bytes()
    original=load(project)
    model={**original,"modules":[load(project.parent/m["source"]) if "source" in m else m for m in original["modules"]]}
    validator.validate(original)
    validator.validate(model)
    assert load(ir/"resolved.cj1")==model and sha(ir/"resolved.cj1")==manifest["sourceHash"]
    assert load(ir/"semantic-plan.json")["executionModel"]==1
    link=load(ir/"runtime-link.json")
    verify_sources([ROOT/"native/core1-compiler",ROOT/"runtime"],link["sources"])
    verify_sources([ir],link["objectHashes"])
    for lib,pin in link["hostedInputs"].items():
        real=Path(subprocess.check_output(["cc","-print-file-name="+lib],text=True).strip())
        assert real.is_absolute() and sha(real)==pin,lib
    assert link["validation"]["applicationBytes"]>0 and link["validation"]["undefinedSymbols"]==[]
    qualification=EVIDENCE/("r15-"+name+".json")
    receipt=load(qualification)
    assert receipt["status"]=="Accepted" and receipt["elf"]==sha(image)==manifest["artifactHash"]==link["artifactHash"]
    assert receipt["buildID"]==manifest["buildID"] and receipt["test"]==sha(ROOT/"tests/core1"/("r15_"+name+".py"))
    for artifact,pin in manifest["intermediates"].items():
        path=ir/artifact
        assert sha(path)==pin
        files[f"{name}/build/{artifact}"]=path.read_bytes()
    files[f"{name}/program"]=image.read_bytes()
    files[f"{name}/manifest.json"]=buildpath.read_bytes()
    return {"elf":sha(image),"manifest":sha(buildpath),"buildID":manifest["buildID"],
            "source":source,"qualification":sha(qualification),"hostedInputs":link["hostedInputs"]}


def main():
    schema=ROOT/"schemas/core1.json"
    definition=load(schema)
    Draft202012Validator.check_schema(definition)
    validator=Draft202012Validator(definition)
    files={}
    products={n:verify(n,*paths,validator,files) for n,paths in TARGETS.items()}
    checks={}
    for label in ("compatibility","affinity","worker-failure","cancel-wait"):
        p=EVIDENCE/("r15-"+label+".json")
        report=load(p)
        assert report["status"]=="Accepted" and report["test"]==sha(ROOT/"tests/core1"/("r15_"+label.replace("-","_")+".py"))
        if label=="worker-failure":
            assert report["publicELF"]==products["atomics"]["elf"]
        checks[label]=sha(p)
    with TemporaryDirectory(dir=EVIDENCE) as tmp, TemporaryDirectory() as native:
        staging,work=Path(tmp),Path(native)
        archive=staging/"r15-products.zip"
        write_archive(archive,files)
        with ZipFile(archive) as z:
            assert z.testzip() is None and set(z.namelist())==set(files)|{"SHA256SUMS"}
            assert z.read("SHA256SUMS").decode().splitlines()==[digest(z.read(n))[7:]+"  "+n for n in sorted(files)]
            for name,product in products.items():
                image=work/name
                info=z.getinfo(name+"/program")
                image.write_bytes(z.read(info))
                image.chmod((info.external_attr>>16)&0o777)
                assert sha(image)==product["elf"]
                if name=="scheduler":
                    product["archivedRun"]=qualify_archive(image,work)
                else:
                    result=subprocess.run([image],input=struct.pack("<Q",0),capture_output=True,timeout=30)
                    words=[w for w, in struct.iter_unpack("<Q",result.stdout)]
                    q=load(EVIDENCE/("r15-"+name+".json"))
                    want=q["publicationRuns"][0] if name=="atomics" else q["runs"]["0"]["words"]
                    assert result.returncode==0 and not result.stderr and words==want
                    product["archivedRun"]={"exit":0,"words":words}
        manifest={"format":"AURA.Core1.ExecutionQualification/1","status":"Accepted","release":"R15/1",
                  "target":"linux-sysv-amd64.aura-core1/1","baseline":BASELINE,"checks":checks,
                  "schema":sha(schema),"archive":sha(archive),"predecessor":sha(EVIDENCE/"r14-build-manifest.json"),
                  "products":products,"test":sha(Path(__file__))}
        path=staging/"r15-build-manifest.json"
        path.write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
        os.replace(archive,EVIDENCE/archive.name)
        os.replace(path,EVIDENCE/path.name)
    print("Accepted extracted scheduler, ownership and atomic programs",manifest["archive"])


if __name__=="__main__":
    main()
