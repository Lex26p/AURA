"""Verify R12 source/schema boundaries and exercise the historical compiler paths it extends."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from jsonschema import Draft202012Validator
from allocation_contracts import ROOT,load,sha

EVIDENCE=ROOT/"evidence/core1"
PROJECT=ROOT/"examples/virtual-memory/project.cj1"


def driver(*args, code=None, env=None):
    proc=subprocess.run(["sh",ROOT/"aura",*args],capture_output=True,env=env,timeout=240)
    res=json.loads(proc.stdout)
    assert not proc.stderr and proc.returncode==(1 if code else 0),(args,proc.stderr,res)
    if code:
        assert not res["published"] and res["diagnostics"][0]["code"]==code,res
    else:
        assert res["status"]=="Accepted",res
    return res


def assembled(model):
    return {**model,"modules":[load(ROOT/"examples"/row["example"] if "example" in row
                                    else PROJECT.parent/row["source"]) for row in model["modules"]]}


def source_contract(work):
    project=load(PROJECT)
    expanded=assembled(project)
    schema=load(ROOT/"schemas/core1.json")
    Draft202012Validator.check_schema(schema)
    check=Draft202012Validator(schema)
    owner=load(PROJECT.parent/"owner-project.cj1")
    for doc in (project,expanded,owner,assembled(owner),load(ROOT/"examples/physical-memory/project.cj1")):
        first=next(check.iter_errors(doc),None)
        assert first is None,(first.absolute_path,first.message[:200]) if first else None
    source=work/"project.cj1"
    src=deepcopy(project)
    for row in src["modules"]:
        if "source" in row:
            (work/row["source"]).write_bytes((PROJECT.parent/row["source"]).read_bytes())
    source.write_text(json.dumps(src))
    pin=next(r for r in src["modules"] if "example" in r)
    pin["sha256"]="0"*64
    source.write_text(json.dumps(src))
    driver("inspect",source,code="SourcePinMismatch")
    pin["example"]="../physical-memory/allocator.cj1"
    source.write_text(json.dumps(src))
    assert not check.is_valid(src)
    driver("inspect",source,code="InvalidCore1CJ1")
    src=deepcopy(project)
    pin=next(r for r in src["project"]["requires"] if r["id"]=="data-model")
    pin["version"]=2
    assert not check.is_valid(src)
    source.write_text(json.dumps(src))
    driver("inspect",source,code="UnknownCapability")
    source.write_text(json.dumps(project))
    # Pad copies of valid source modules: this measures byte accounting separately from semantic complexity.
    sizes=[]
    for row in project["modules"]:
        if "source" in row:
            p=work/row["source"]
            raw=p.read_bytes()
            p.write_bytes(raw.ljust(max(len(raw),620_000),b" "))
            sizes.append(p.stat().st_size)
    assert sum(sizes)>1<<20 and max(sizes)<=1<<20
    driver("inspect",source)
    driver("inspect",source,code="ProjectBudgetExceeded",env={**os.environ,"AURA_MAX_PROJECT_BYTES":"1048576"})
    raw=source.read_bytes()
    total=len(raw)+sum(sizes)+sum((ROOT/"examples"/r["example"]).stat().st_size
                                  for r in project["modules"] if "example" in r)
    source.write_bytes(raw+b" ")
    driver("inspect",source,code="ProjectBudgetExceeded",env={**os.environ,"AURA_MAX_PROJECT_BYTES":str(total)})
    return {"schema":sha(ROOT/"schemas/core1.json"),"resolvedModules":[m["id"] for m in expanded["modules"]],
            "localDocumentBytes":sizes,"aggregateAccepted":sum(sizes),"configuredLimit":1048576,
            "projectBytesIncludingDependencies":total,"singleExtraSourceByteRefused":True,
            "rejections":["SourcePinMismatch","InvalidCore1CJ1","UnknownCapability","ProjectBudgetExceeded"]}


def compatibility(work):
    old=load(EVIDENCE/"r11-compatibility.json")["inspections"]
    def inspect(row):
        source=ROOT/row["source"]
        assert sha(source)==row["sourceHash"]
        assert driver("inspect",source)["profile"]==row["profile"]
        return row["source"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        controls=list(pool.map(inspect,old))
    r11=load(EVIDENCE/"r11-build-manifest.json")
    image=work/"legacy"
    build=driver("build",ROOT/"examples/physical-memory/project.cj1","--output",image)
    assert sha(image)==build["artifactHash"]==r11["elf"]
    words=r11["archivedRun"]["inputWords"]
    child=subprocess.run([image],input=struct.pack("<"+"Q"*len(words),*words),capture_output=True,timeout=15)
    replies=[list(row) for row in struct.iter_unpack("<12Q",child.stdout)]
    assert child.returncode==0 and not child.stderr and replies==r11["archivedRun"]["replies"]
    # Exercise the existing R9 independent library installation, without re-running its acceptance suite.
    releases={}
    package=EVIDENCE/"r9-products.zip"
    with ZipFile(package) as z:
        for name in ("traits.aulib","inventory-v2.aulib"):
            library=work/name
            library.write_bytes(z.read("packages/"+name))
            assert driver("package","install",library,"--store",work/"store")["status"]=="Accepted"
            releases[name]=sha(library)
    return {"inspected":controls,"r11":{"expectedELF":r11["elf"],"actualELF":build["artifactHash"],
            "replies":replies},"installedR9Packages":releases}


def main():
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        result={"status":"Accepted","loading":source_contract(work),"compatibility":compatibility(work)}
    (EVIDENCE/"r12-profile.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted multi-module loading, pins, schema, R9 packages and historical programs")


if __name__=="__main__":
    main()
