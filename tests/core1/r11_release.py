"""Verify producer, compiler inputs and link receipts, then execute the archived qualification ELF."""
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_contracts import ROOT,load,sha
from allocation_package import canonical,check_build_id,digest,verify_sources,write_archive


def main():
    evidence=ROOT/"evidence/core1"
    examples=ROOT/"examples/physical-memory"
    image=ROOT/"build/core1/r11/frame-allocator"
    ir=Path(str(image)+".build")
    sidecar=Path(str(image)+".manifest.json")
    manifest=load(sidecar)
    check_build_id(manifest,b"aura:core1-program:build:1\0")
    r10=load(evidence/"r10-build-manifest.json")
    assert manifest["hostProfile"]["acceptedReleaseManifest"]==sha(evidence/"r10-build-manifest.json")
    assert manifest["compiler"]["buildID"]==r10["nativeProducer"]
    assert manifest["compiler"]["artifactHash"]==r10["producerELF"]
    for label in ("allocator","maps"):
        receipt=load(evidence/("r11-"+label+".json"))
        assert receipt["status"]=="Accepted" and receipt["elf"]==sha(image)
        if "buildID" in receipt:
            assert receipt["buildID"]==manifest["buildID"]
    project=load(examples/"project.cj1")
    resolved={**project,"modules":[load(examples/m["source"]) for m in project["modules"]]}
    assert canonical(resolved)==(ir/"resolved.cj1").read_bytes()
    assert sha(ir/"resolved.cj1")==manifest["sourceHash"]
    host=[ROOT/"native/core1-compiler",ROOT/"tools",ROOT/"manifests",ROOT/"archive/core0-rc1/w5"]
    verify_sources(host,manifest["hostSources"])
    verify_sources([ROOT/"catalog"],{n+".json":h for n,h in manifest["catalogHashes"].items()})
    link=load(ir/"runtime-link.json")
    verify_sources([ROOT/"runtime",ROOT/"native/core1-compiler"],link["sources"])
    assert link["artifactHash"]==manifest["artifactHash"]==sha(image)
    assert link["validation"]["applicationBytes"]>0
    verify_sources([ir],link["objectHashes"])
    files={"memory/program":image.read_bytes(),"memory/manifest.json":sidecar.read_bytes()}
    for name,pin in manifest["sourceFiles"].items():
        src=examples/("project.cj1" if name=="project" else name)
        assert sha(src)==pin
        files["memory/source/"+src.name]=src.read_bytes()
    for name,pin in manifest["intermediates"].items():
        assert sha(ir/name)==pin
        files["memory/build/"+name]=(ir/name).read_bytes()
    inputs=[4096,0,4,64,1,2, 0,4,0, 1,2,17,0,0, 3,0,2,17,1]
    with TemporaryDirectory(dir=evidence) as tmp, TemporaryDirectory() as runtime:
        archive=Path(tmp)/"r11-products.zip"
        write_archive(archive,files)
        with ZipFile(archive) as z:
            assert z.testzip() is None
            member=z.getinfo("memory/program")
            executable=Path(runtime)/"frame-allocator"
            executable.write_bytes(z.read(member))
            executable.chmod((member.external_attr>>16)&0o777)
        wire=struct.pack("<"+"Q"*len(inputs),*inputs)
        run=subprocess.run([executable],input=wire,capture_output=True,timeout=20)
        replies=list(struct.iter_unpack("<12Q",run.stdout))
        assert run.returncode==0 and not run.stderr and len(replies)==3
        assert replies[0]==(0,0,0,0,4,4,0,0,0,4,16384,0)
        assert replies[1]==(0,0,1,1,4,2,2,0,1,2,8192,0)
        assert replies[2]==replies[0]
        receipt={"status":"Accepted","format":"AURA.Core1.Qualification/1",
                 "baseline":"497174914a5cffdea23a57d63154cfb25e3ed7e0","target":"Linux x86-64 System V AMD64",
                 "producer":manifest["compiler"],"hostProfile":manifest["hostProfile"],"elf":sha(executable),
                 "buildID":manifest["buildID"],"programManifest":sha(sidecar),"archive":sha(archive),
                 "sourceFiles":manifest["sourceFiles"],"nativeFunctions":len(link["functions"]),
                 "linkValidation":link["validation"],"archivedRun":{"exit":run.returncode,"inputWords":inputs,"replies":replies}}
        record=Path(tmp)/"receipt.json"
        record.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        os.replace(archive,evidence/"r11-products.zip")
        os.replace(record,evidence/"r11-build-manifest.json")
    print("Accepted",receipt["elf"],receipt["archive"])


if __name__=="__main__":
    main()
