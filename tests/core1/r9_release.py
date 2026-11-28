"""Seal the accepted compiler and three integrated R9 clients with their verified provenance."""
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_contracts import ROOT, load, sha
from allocation_package import canonical, check, check_build_id, digest, verify_sources, write_archive

EVIDENCE=ROOT/"evidence/core1"
OUT=ROOT/"build/core1/r9"
CODE=ROOT/"native/core1-compiler"


def check_archived_programs(archive):
    with TemporaryDirectory() as tmp:
        compiler=Path(tmp)/"core1c"
        compiler.write_bytes(archive.read("compiler/core1c"))
        compiler.chmod((archive.getinfo("compiler/core1c").external_attr >> 16) & 0o777)
        version=subprocess.check_output([compiler,"--version"],timeout=10).decode().strip()
        check(version=="AURA Core1 Compiler R9/1; producer Core1 R7/1","archived compiler")
        for client,inputs,expected in (("a1",[0,4,9,0,0,7],[1,1,0]),
                                       ("a2",[3,0],[55]),("a3",[0,4,9,0,0,7],[1,2,0])):
            name="clients/"+client+"/program"
            exe=Path(tmp)/client
            exe.write_bytes(archive.read(name))
            exe.chmod((archive.getinfo(name).external_attr >> 16) & 0o777)
            packet=struct.pack("<"+"I"*len(inputs),*inputs)
            result=subprocess.run([exe],input=packet,capture_output=True,timeout=15)
            check(result.returncode==0 and list(struct.unpack("<"+"I"*len(expected),result.stdout))==expected,
                  "executed release "+client)
            if client=="a2":
                events=list(struct.iter_unpack("<4I",result.stderr))
                check(len(events)==2 and [row[0] for row in events]==[1,2]
                      and events[0][1:]==events[1][1:] and events[0][-1]==55,"archived resource lifecycle")
            else:
                check(not result.stderr,client+" stderr")


def main():
    files={}
    def take(name,path,expected=None):
        raw=path.read_bytes()
        if expected:
            check(digest(raw)==expected,name)
        files[name]=raw
    cm=OUT/"compiler/core1c.manifest.json"
    compiler=load(cm)
    baseline=load(EVIDENCE/"r7-compiler.manifest.json")
    check_build_id(compiler,b"aura:core1-compiler:build:1\0")
    check(compiler["compilerVersion"]=="R9/1" and compiler["producer"]["buildID"]==baseline["buildID"]
          and compiler["producer"]["artifactHash"]==baseline["artifactHash"],"compiler lineage")
    check(compiler["producer"]["releasePackage"]==sha(EVIDENCE/"r7-products.zip")
          and compiler["producer"]["hostArchive"]==sha(CODE/"bootstrap-inputs/r7-host.zip"),"sealed R7 inputs")
    verify_sources([CODE],compiler["inputs"])
    for unit,receipt in baseline["unitReceipts"].items():
        check(compiler["unitReceipts"][unit]["object"]==receipt["object"],"unchanged machine object "+unit)
    take("compiler/core1c",OUT/"compiler/core1c",compiler["artifactHash"])
    take("compiler/core1c.manifest.json",cm)
    physical=OUT/"compiler/core1c.build"
    for unit,receipt in compiler["unitReceipts"].items():
        unit_m=physical/(unit+".manifest.json")
        raw=load(unit_m)
        take("compiler/bootstrap/"+unit_m.name,unit_m,receipt.get("r7ProgramManifest",receipt.get("w5Manifest")))
        if "r7ProgramManifest" in receipt:
            check_build_id(raw,b"aura:core1-program:build:1\0")
            check(raw["compiler"]["buildID"]==baseline["buildID"],"native policy producer "+unit)
            take("compiler/bootstrap/"+unit+".sir",physical/(unit+".sir"),raw["intermediates"]["module.sir"])
        val=physical/(unit+".validation.json")
        check(load(val)["status"]=="Accepted","compiler unit "+unit)
        take("compiler/bootstrap/"+val.name,val)
        back=physical/(unit+".backend.json")
        if back.exists():
            check(receipt["object"] in load(back)["objects"].values(),unit+" object")
            take("compiler/bootstrap/"+back.name,back)
    for dirname,program in (("a1","search"),("a2","owned"),("a3","client")):
        image=OUT/dirname/program
        prefix="clients/"+dirname+"/"
        manifest=Path(str(image)+".manifest.json")
        m=load(manifest)
        check_build_id(m,b"aura:core1-program:build:1\0")
        check(m["compiler"]["buildID"]==compiler["buildID"],dirname+" current compiler")
        receipt=load(EVIDENCE/("r9-"+dirname+".json"))
        accepted=receipt["clientV2"] if dirname=="a3" else receipt
        image_hash=accepted["artifactHash"] if dirname=="a3" else accepted["elf"]
        check(receipt["status"]=="Accepted" and accepted["buildID"]==m["buildID"]
              and image_hash==m["artifactHash"],dirname+" executed product")
        verify_sources([CODE,ROOT/"tools",ROOT/"manifests"],m["hostSources"])
        verify_sources([ROOT/"catalog"],{k+".json":v for k,v in m["catalogHashes"].items()})
        art=Path(str(image)+".build")
        link=load(art/"runtime-link.json")
        verify_sources([ROOT/"runtime",CODE],link["sources"])
        check(link["artifactHash"]==m["artifactHash"] and link["objectHashes"]==m["dataFlow"]["objects"]
              and link["validation"]["applicationBytes"]>0 and not link["validation"]["undefinedSymbols"],
              dirname+" machine validation")
        for name,want in m["intermediates"].items():
            take(prefix+"ir/"+name,art/name,want)
        take(prefix+"program",image,m["artifactHash"])
        take(prefix+"manifest.json",manifest)
    for lock_name,inventory,vname in (("v1.lock","inventory-v1.aulib","client-v1"),
                                      ("client.lock","inventory-v2.aulib","client")):
        path=OUT/"a3"/lock_name
        lock=load(path)
        resolution=load(OUT/"a3"/(vname+".manifest.json"))["libraryModules"]
        check(digest(canonical(lock))==resolution["lockDigest"] and lock["packages"]==resolution["packages"],
              "archive lockfile "+lock_name)
        take("packages/"+lock_name,path)
        for package,filename in (("inventory",inventory),("coreTraits","traits.aulib")):
            take("packages/"+filename,OUT/"a3"/filename,lock["packages"][package]["contentHash"])
    with TemporaryDirectory(dir=EVIDENCE) as tmp:
        path=Path(tmp)/"r9-products.zip"
        write_archive(path,files)
        with ZipFile(path) as z:
            check(z.testzip() is None and all(z.read(k)==v for k,v in files.items()),"release bytes")
            check_archived_programs(z)
        os.replace(path,EVIDENCE/"r9-products.zip")
    (EVIDENCE/"r9-compiler.manifest.json").write_bytes(cm.read_bytes())
    print("Accepted",len(files),"members",sha(EVIDENCE/"r9-products.zip"))


if __name__=="__main__":
    main()
