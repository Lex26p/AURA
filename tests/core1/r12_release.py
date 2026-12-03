"""Verify the R12 build from its inputs to the ELF, pack it, and run the extracted image."""
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_contracts import ROOT,load,sha
from allocation_package import canonical,check_build_id,digest,verify_sources,write_archive


def collect(name, image, project_name, acceptance, files):
    evidence=ROOT/"evidence/core1"
    source=ROOT/"examples/virtual-memory"
    manifest_path=Path(str(image)+".manifest.json")
    manifest=load(manifest_path)
    ir=Path(str(image)+".build")
    check_build_id(manifest,b"aura:core1-program:build:1\0")
    prior=evidence/"r11-build-manifest.json"
    assert manifest["hostProfile"]["previous"]=="R11/1" and manifest["hostProfile"]["acceptedReleaseManifest"]==sha(prior)
    assert manifest["compiler"]==load(prior)["producer"]
    verify_sources([ROOT/"native/core1-compiler",ROOT/"tools",ROOT/"manifests",ROOT/"archive/core0-rc1/w5"],
                   manifest["hostSources"])
    verify_sources([ROOT/"catalog"],{n+".json":h for n,h in manifest["catalogHashes"].items()})
    link=load(ir/"runtime-link.json")
    verify_sources([ROOT/"runtime",ROOT/"native/core1-compiler"],link["sources"])
    verify_sources([ir],link["objectHashes"])
    if name=="vmm":
        calls=link["functions"]
        assert {"allocate","allocateAt"}<=calls["vmMap"]["calls"].keys()
        assert calls["vmReleaseGrant"]["calls"]["release"]>0
    assert link["artifactHash"]==manifest["artifactHash"]==sha(image)==acceptance["elf"]
    if "buildID" in acceptance:
        assert acceptance["buildID"]==manifest["buildID"]
    files[name+"/program"]=image.read_bytes()
    files[name+"/manifest.json"]=manifest_path.read_bytes()
    for member,pin in manifest["sourceFiles"].items():
        p=ROOT/member if member.startswith("examples/") else source/(project_name if member=="project" else member)
        assert sha(p)==pin
        files[str(p.relative_to(ROOT))]=p.read_bytes()
    project=load(source/project_name)
    actual={**project,"modules":[load(ROOT/"examples"/m["example"] if "example" in m else source/m["source"])
                                for m in project["modules"]]}
    assert canonical(actual)==(ir/"resolved.cj1").read_bytes() and sha(ir/"resolved.cj1")==manifest["sourceHash"]
    for member,pin in manifest["intermediates"].items():
        assert sha(ir/member)==pin
        files[name+"/build/"+member]=(ir/member).read_bytes()
    types=load(ir/"semantic-plan.json")["types"]
    assert (types["PageEntry"]["size"],types["PageEntry"]["align"],types["Array<PageEntry,512>"]["size"])==(8,8,4096)
    return {"elf":sha(image),"buildID":manifest["buildID"],"programManifest":sha(manifest_path),
            "sourceFiles":manifest["sourceFiles"],"nativeFunctions":len(link["functions"]),"linkValidation":link["validation"],
            "checkedLayout":{"pte":types["PageEntry"],"table":types["Array<PageEntry,512>"]},
            "hostProfile":manifest["hostProfile"],"producer":manifest["compiler"]}


def main():
    evidence=ROOT/"evidence/core1"
    directory=ROOT/"build/core1/r12"
    files={}
    receipt=collect("vmm",directory/"vmm","project.cj1",load(evidence/"r12-vmm.json"),files)
    ownership=load(evidence/"r12-ownership.json")
    owner=collect("owner",directory/"owner-transfer","owner-project.cj1",ownership,files)
    with TemporaryDirectory(dir=evidence) as temp, TemporaryDirectory() as run_dir:
        archive=Path(temp)/"r12-products.zip"
        write_archive(archive,files)
        with ZipFile(archive) as z:
            assert z.testzip() is None
            assert set(z.namelist())==files.keys()|{"SHA256SUMS"}
            sums=z.read("SHA256SUMS").decode("ascii").splitlines()
            assert sums==[digest(z.read(n))[7:]+"  "+n for n in sorted(files)]
            assert all(z.read(n)==raw for n,raw in files.items())
            item=z.getinfo("vmm/program")
            binary=Path(run_dir)/"vmm"
            binary.write_bytes(z.read(item))
            binary.chmod((item.external_attr>>16)&0o777)
            component=Path(run_dir)/"owner"
            component.write_bytes(z.read("owner/program"))
            component.chmod((z.getinfo("owner/program").external_attr>>16)&0o777)
        observed=subprocess.run([component],capture_output=True,timeout=30)
        returned=[n for n, in struct.iter_unpack("<Q",observed.stdout)]
        assert observed.returncode==0 and not observed.stderr and returned==ownership["native"]
        owner["archivedRun"]={"exit":observed.returncode,"words":returned}
        from r12_vmm import AUTO, PAGE, REPLY
        words=[0,64,16,4, 1,9,0,0,0,0, 3,9,0,PAGE,7,AUTO, 4,9,77,5,0,0, 2,9,0,0,0,0]
        proc=subprocess.run([binary],input=struct.pack("<"+"Q"*len(words),*words),capture_output=True,timeout=30)
        rows=list(REPLY.iter_unpack(proc.stdout))
        assert not proc.stderr and proc.returncode==0 and len(rows)==5 and all(r[0]==0 for r in rows)
        assert rows[2][2:4]==(7,PAGE) and rows[3][1:4]==(rows[2][1]+77,7,PAGE)
        assert rows[-1]==rows[0] and rows[-1][10:12]==(0,64)
        receipt.update(status="Accepted",format="AURA.Core1.DataModelQualification/1",
                       baseline="1c8e1fd01dd6f75f5b0015194d651cff201f8248",platform="Linux x86-64 System V AMD64",
                       archive=sha(archive),ownerTransfer=owner,
                       archivedRun={"exit":proc.returncode,"inputWords":words,"replies":rows})
        record=Path(temp)/"receipt.json"
        record.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        os.replace(archive,evidence/"r12-products.zip")
        os.replace(record,evidence/"r12-build-manifest.json")
    print("Accepted extracted VMM",receipt["elf"],receipt["archive"])


if __name__=="__main__":
    main()
