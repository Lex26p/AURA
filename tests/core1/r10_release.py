"""Seal the five verified R10 clients and their source, IR, object and producer identities."""
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_contracts import ROOT,load,sha
from allocation_package import canonical,check_build_id,digest,verify_sources,write_archive

HERE=ROOT/"native/core1-compiler"
OUT=ROOT/"build/core1/r10"
E=ROOT/"evidence/core1"


def check_client(image,source,evidence):
    manifest=load(Path(str(image)+".manifest.json"))
    ir=Path(str(image)+".build")
    check_build_id(manifest,b"aura:core1-program:build:1\0")
    assert manifest["artifactHash"]==sha(image)==evidence["elf"]
    assert manifest["buildID"]==evidence["buildID"]
    assert manifest["sourceHash"]==digest(canonical(load(source)))
    verify_sources([HERE,ROOT/"tools",ROOT/"manifests"],manifest["hostSources"])
    verify_sources([ROOT/"catalog"],{k+".json":v for k,v in manifest["catalogHashes"].items()})
    assert all(sha(ir/name)==h for name,h in manifest["intermediates"].items())
    link=load(ir/"runtime-link.json")
    verify_sources([HERE,ROOT/"runtime"],link["sources"])
    assert link["artifactHash"]==manifest["artifactHash"] and link["validation"]["applicationBytes"]>0
    return manifest


def run_packed(name,binary):
    if name=="wideSearch":
        packet=struct.pack("<IQ3I",7,3,4,7,9)
        expected=0,struct.pack("<IQI",1,1,7)
    elif name=="wideSizes":
        packet=struct.pack("<IQ",17,7)
        expected=0,struct.pack("<IQQIQ",17,28,31,31,(1<<64)-1)
    elif name=="ownership":
        packet=struct.pack("<III",3,0,0)
        expected=0,struct.pack("<III",1048577,524288,0)
    elif name=="removal":
        packet=struct.pack("<III",0,0,0)
        expected=0,struct.pack("<II",1,2)
    else:
        packet=b""
        expected=19,b""
    run=subprocess.run([binary],input=packet,capture_output=True,timeout=90,env={**os.environ,"AURA_WORKERS":"2"})
    assert (run.returncode,run.stdout)==expected,(name,run.returncode,run.stdout,run.stderr[:80])
    if name=="removal":
        acquire,release=struct.iter_unpack("<6I",run.stderr)
        assert acquire[0]==1 and release[0]==2 and acquire[1:]==release[1:]
        assert (acquire[1] or acquire[2]) and acquire[3:]==(77,22,0)
    else:
        assert not run.stderr,(name,run.stderr[:80])
    return {"exit":run.returncode,"inputHex":packet.hex(),"stdoutHex":run.stdout.hex(),"stderrHex":run.stderr.hex()}


def main():
    producer=load(E/"r9-compiler.manifest.json")
    check_build_id(producer,b"aura:core1-compiler:build:1\0")
    baseline=E/"r9-products.zip"
    checksum=sha(baseline)
    assert checksum=="sha256:a318858b9331ed75f49cbde55127c7c9404c5b7baa31f39a13bc26e489be0867"
    with ZipFile(baseline) as z:
        assert digest(z.read("compiler/core1c"))==producer["artifactHash"]
    sizes=load(E/"r10-sizes.json")["products"]
    clients=[("wideSearch",OUT/"size/wideSearch",sizes["wideSearch"]),("wideSizes",OUT/"size/wideSizes",sizes["wideSizes"]),
             ("registry-workers",OUT/"registry/aura-workers",load(E/"r10-registries.json")["client"]),
             ("ownership",OUT/"ownership/client",load(E/"r10-ownership.json")),
             ("removal",OUT/"ownership/removal/client",load(E/"r10-removal.json"))]
    files={}
    releases={}
    for name,image,receipt in clients:
        source=ROOT/"examples/hardening"/(name+".cj1")
        m=check_client(image,source,receipt)
        assert m["compiler"]["buildID"]==producer["buildID"] and m["hostProfile"]["sealedRelease"]==checksum
        path=Path(str(image)+".build")
        files[name+"/program"]=image.read_bytes()
        files[name+"/source.cj1"]=source.read_bytes()
        files[name+"/manifest.json"]=Path(str(image)+".manifest.json").read_bytes()
        for member,h in m["intermediates"].items():
            files[name+"/ir/"+member]=(path/member).read_bytes()
        releases[name]={"compiler":m["compiler"],"sourceHash":sha(source),"hostProfile":m["hostProfile"],
                        "elf":m["artifactHash"],"buildID":m["buildID"],"programManifest":digest(files[name+"/manifest.json"]),
                        "intermediates":m["intermediates"]}
    with TemporaryDirectory(dir=E) as stage,TemporaryDirectory() as runtime:
        archive=Path(stage)/"r10-products.zip"
        write_archive(archive,files)
        with ZipFile(archive) as z:
            assert z.testzip() is None
            for name in releases:
                binary=Path(runtime)/name
                binary.write_bytes(z.read(name+"/program"))
                binary.chmod((z.getinfo(name+"/program").external_attr >> 16) & 0o777)
                releases[name]["archivedExecution"]=run_packed(name,binary)
        manifest={"format":"AURA.Core1.FoundationRelease/1","baseline":"ecbc2927f9a17fbee075386a57ba63902ad845d2",
                  "target":"Linux x86-64, System V AMD64","nativeProducer":producer["buildID"],
                  "producerELF":producer["artifactHash"],"producerArchive":checksum,"programs":releases,
                  "archive":sha(archive),"status":"Accepted"}
        record=Path(stage)/"manifest.json"
        record.write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
        os.replace(archive,E/"r10-products.zip")
        os.replace(record,E/"r10-build-manifest.json")
    print("Accepted",len(releases),"extracted Linux ELF programs",manifest["archive"])


if __name__=="__main__":
    main()
