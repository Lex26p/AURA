"""Check the schema, provenance and automatic cleanup of the distributed R13 ELF."""
import argparse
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


EVIDENCE = ROOT / "evidence/core1"
PROJECT = ROOT / "examples/memory-regions/project.cj1"
BASELINE = "388ad325d5a1a81b2bff3627a9dc0b35def9cf85"


def automatic(image):
    packet = struct.pack("<8Q",8,0,0,0,0,0,0,0)
    run = subprocess.run([image],input=packet,capture_output=True,timeout=20)
    assert run.returncode == 0 and not run.stderr, (run.returncode,run.stderr,run.stdout)
    rows = list(struct.iter_unpack("<4Q",run.stdout))
    assert len(rows)==3, rows
    init, failed, recovered = rows
    assert init[:2]==(80,0) and init[2]>0 and init[3]==4, rows
    assert failed[:2]==(81,14) and failed[2] not in (0,init[2]) and failed[3]==3, rows
    assert recovered==(82,0,0,0), rows
    return {"input":list(struct.unpack("<8Q",packet)),"replies":rows,"exit":run.returncode}


def verify_program(image, files):
    manifest_path = Path(str(image)+".manifest.json")
    manifest = load(manifest_path)
    check_build_id(manifest,b"aura:core1-program:build:1\0")
    previous = EVIDENCE/"r12-build-manifest.json"
    assert manifest["hostProfile"]["release"]=="R13/1" and manifest["hostProfile"]["previous"]=="R12/1"
    assert manifest["hostProfile"]["acceptedReleaseManifest"]==sha(previous)
    assert manifest["compiler"]==load(previous)["producer"]
    verify_sources([ROOT/"native/core1-compiler",ROOT/"tools",ROOT/"manifests",ROOT/"archive/core0-rc1/w5"],
                   manifest["hostSources"])
    verify_sources([ROOT/"catalog"],{k+".json":v for k,v in manifest["catalogHashes"].items()})
    example = PROJECT.parent
    project = load(PROJECT)
    expanded = {**project,"modules":[load(example/r["source"]) for r in project["modules"]]}
    schema = load(ROOT/"schemas/core1.json")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    validator.validate(project)
    validator.validate(expanded)
    older = load(ROOT/"examples/virtual-memory/project.cj1")
    validator.validate(older)
    invalid = {**expanded,"project":older["project"]}
    assert not validator.is_valid(invalid), "R12 schema admitted R13 functions"
    ir = Path(str(image)+".build")
    assert canonical(expanded)==(ir/"resolved.cj1").read_bytes()
    assert sha(ir/"resolved.cj1")==manifest["sourceHash"]
    assert manifest["sourceFiles"].keys()=={"project",*(r["source"] for r in project["modules"])}
    for name,pin in manifest["sourceFiles"].items():
        source = PROJECT if name=="project" else example/name
        assert sha(source)==pin
        files[source.relative_to(ROOT).as_posix()]=source.read_bytes()
    plan = load(ir/"semantic-plan.json")
    assert plan["regionModel"]==1 and plan["dataModel"]==1
    catalog = load(ROOT / "catalog/memory-regions.json")
    assert all(t in plan["types"] for t in (*catalog["owners"], "AddressToken", "RegionStatus"))
    link = load(ir/"runtime-link.json")
    verify_sources([ROOT/"runtime",ROOT/"native/core1-compiler"],link["sources"])
    verify_sources([ir],link["objectHashes"])
    assert "regions.o" in link["objectHashes"] and not link["validation"]["undefinedSymbols"]
    assert link["artifactHash"]==manifest["artifactHash"]==sha(image)
    files["manager/program"]=image.read_bytes()
    files["manager/manifest.json"]=manifest_path.read_bytes()
    for name,pin in manifest["intermediates"].items():
        assert sha(ir/name)==pin
        files["manager/build/"+name]=(ir/name).read_bytes()
    return {"status":"Accepted","format":"AURA.Core1.MemoryRegionQualification/1","baseline":BASELINE,
            "platform":"Linux x86-64 System V AMD64","producer":manifest["compiler"],"hostProfile":manifest["hostProfile"],
            "elf":sha(image),"buildID":manifest["buildID"],"sourceFiles":manifest["sourceFiles"],
            "manifest":sha(manifest_path),"schema":sha(ROOT/"schemas/core1.json"),"linkValidation":link["validation"]}


def verify_qualification(receipt):
    receipts = {}
    for name in ("manager", "provider", "lifetimes", "compatibility"):
        path = EVIDENCE / f"r13-{name}.json"
        result = load(path)
        test_hash = sha(ROOT / "tests/core1" / f"r13_{name}.py")
        assert result["status"] == "Accepted", name
        if "test" in result:
            assert result["test"] == test_hash, name
        receipts[name] = {"receipt": sha(path), "test": test_hash}
    manager = load(EVIDENCE / "r13-manager.json")
    assert manager["elf"] == receipt["elf"]
    provider = load(EVIDENCE / "r13-provider.json")
    assert provider["source"] == sha(ROOT / "runtime/regions.c")
    lifetimes = load(EVIDENCE / "r13-lifetimes.json")
    assert lifetimes["lifetimeAnalyzer"] == sha(ROOT / "native/core1-compiler/region_semantic.py")
    compatibility = load(EVIDENCE / "r13-compatibility.json")
    assert compatibility["r12"]["elf"] == load(EVIDENCE / "r12-build-manifest.json")["elf"]
    assert compatibility["cancelWithReleaseRefusal"]["source"] == sha(ROOT / "tests/core1/r13_task_cancel.c")
    receipt["executionTests"] = {"sessions":manager["runs"], "events":manager["events"]}
    receipt["qualification"] = receipts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf",type=Path,default=ROOT/"build/core1/r13/region-manager")
    parser.add_argument("--auto-only",action="store_true")
    args = parser.parse_args()
    # The public ELF and its manifest are sibling links of one published build.
    image=args.elf.absolute()
    if args.auto_only:
        print(json.dumps(automatic(image)))
        return
    files = {}
    receipt = verify_program(image,files)
    verify_qualification(receipt)
    with TemporaryDirectory(dir=EVIDENCE) as temp, TemporaryDirectory() as run:
        archive = Path(temp)/"r13-products.zip"
        write_archive(archive,files)
        binary = Path(run)/"program"
        with ZipFile(archive) as z:
            assert z.testzip() is None and set(z.namelist())==files.keys()|{"SHA256SUMS"}
            checksums = [digest(z.read(n))[7:]+"  "+n for n in sorted(files)]
            assert z.read("SHA256SUMS").decode().splitlines()==checksums
            assert all(z.read(n)==content for n,content in files.items())
            member = z.getinfo("manager/program")
            binary.write_bytes(z.read(member))
            binary.chmod((member.external_attr>>16)&0o777)
        receipt["archivedAutomaticCleanup"]=automatic(binary)
        receipt["archive"]=sha(archive)
        record = Path(temp)/"receipt.json"
        record.write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
        os.replace(archive,EVIDENCE/archive.name)
        os.replace(record,EVIDENCE/"r13-build-manifest.json")
    print("Accepted archived R13 region manager",receipt["elf"],receipt["archive"])


if __name__=="__main__":
    main()
