"""Exercise the public offline pipeline with contradictory producer claims and partial releases.

All alternatives come from ordinary, previously accepted W5 examples. No compiler,
assembler or executable is run by these tests. Files are copied only into a fresh
temporary evidence bundle before selecting one artifact through the CLI path resolver.
"""
import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

from w6 import evidence
from w6.cli import select
from w6.common import ROOT, Issue, sha, wire
from w6.pipeline import validate
from w6.provenance import trust, versions


OUTPUT=ROOT/"w6/results/provenance-faults.json"
FIX=ROOT/"w5/artifacts/programs/A-hello"
FOREIGN=ROOT/"w5/artifacts/programs/B-arithmetic"
SOURCE=ROOT/"w5/examples/A-hello.cj1"
MIR_FILES=("sources.json","module.sir","module.oir","module.mir")
ASM_FILES=(*MIR_FILES,"module.s","start.s","unit0000.s")


def specimen(stage, change, selected=None, subset=False):
    with tempfile.TemporaryDirectory(prefix="aura-w6-provenance-") as scratch:
        work=Path(scratch)
        folder=work/"kept.build"
        folder.mkdir()
        record=json.loads((FIX/"A-hello.manifest.json").read_bytes())
        if subset:
            names=MIR_FILES if stage=="mir" else ASM_FILES
            if stage=="object":
                names=(*ASM_FILES,"module.o","unit0000.o","start.o")
        else:
            names=tuple(record["intermediates"])
            shutil.copyfile(FIX/"A-hello",work/"kept")
        for name in names:
            shutil.copyfile(FIX/"A-hello.build"/name,folder/name)
        source=SOURCE

        if change=="link-address":
            record["link"]["entryAddress"]+=1
        elif change=="link-relocation":
            record["link"]["relocations"][0]["displacement"]+=1
        elif change=="symbol":
            record["symbols"]["_start"]["size"]+=1
        elif change=="w4text":
            record["w4ObjectTextHash"]="0"*64
        elif change=="producer-status":
            record["validation"]["etRel"]="Rejected"
        elif change=="unit-owner":
            record["units"]["unit0000"]=["unrelated","app"]
        elif change=="historical-tool":
            record["tools"]["as"]["version"]+=" changed"
        elif change=="target-profile":
            record["targetProfile"]="not-the-profile"
        elif change=="wrong-source":
            source=ROOT/"w5/examples/B-arithmetic.cj1"
        elif change in ("proof-image","proof-w4","proof-partition"):
            name="elf-validation.json"
            detail=json.loads((folder/name).read_bytes())
            if change=="proof-image":
                detail["image"]["entry"]+=1
            elif change=="proof-w4":
                detail["w4"]["status"]="Rejected"
            else:
                detail["partition"]["status"]="Rejected"
            (folder/name).write_bytes(wire(detail))
            record["intermediates"][name]=sha((folder/name).read_bytes())
        elif change in ("foreign-unit","foreign-start","foreign-oir","foreign-unit-object"):
            name={"foreign-unit":"unit0000.s","foreign-start":"start.s","foreign-oir":"module.oir","foreign-unit-object":"unit0000.o"}[change]
            other=(FOREIGN/"B-arithmetic.build"/name).read_bytes()
            assert other!=(folder/name).read_bytes(),name
            (folder/name).write_bytes(other)
            record["intermediates"][name]=sha(other)
            if name in record["objects"]:
                record["objects"][name]=sha(other)
        elif change=="missing-prefix":
            (folder/"module.sir").unlink()
        elif change is not None:
            raise ValueError(change)
        manifest=work/"kept.manifest.json"
        manifest.write_bytes(wire(record))
        path=manifest if selected is None else folder/selected
        build,authority=select(path,source)
        result=validate(build,source=authority,stage=stage,fresh=True,baseline=BASELINE)
        return {"status":result["status"],"code":result["diagnostics"][0]["code"] if result["diagnostics"] else None,
                "checked":result["checked"],"scope":stage,"selected":selected or "manifest",
                "artifactHash":result["artifactHash"],"sourceRevision":record["revision"],
                "manifestSHA256":sha(manifest.read_bytes()),"ELFPresent":(work/"kept").exists()}


CASES=(
    ("valid ELF","Accepted","elf",None,None,False),
    ("producer link entry","Rejected","elf","link-address",None,False),
    ("producer relocation detail","Rejected","elf","link-relocation",None,False),
    ("producer symbol extent","Rejected","elf","symbol",None,False),
    ("producer W4 text digest","Rejected","elf","w4text",None,False),
    ("producer verdict","Rejected","elf","producer-status",None,False),
    ("producer unit owner","Rejected","elf","unit-owner",None,False),
    ("historical W5 tool identity","Rejected","elf","historical-tool",None,False),
    ("independently selected other source","Rejected","mir","wrong-source","module.mir",True),
    ("source-linked early profile","Rejected","mir","target-profile","module.mir",True),
    ("raw source-closure MIR prefix; no ELF","Accepted","mir",None,"module.mir",True),
    ("wrong artifact stage","Rejected","mir",None,"module.oir",True),
    ("nonexistent neighboring MIR","Rejected","mir",None,"unrelated.mir",True),
    ("partially missing legal evidence","Unknown","mir","missing-prefix","module.mir",True),
    ("mixed OIR from another release","Rejected","mir","foreign-oir","module.mir",True),
    ("canonical whole assembly without objects or ELF","Accepted","assembly",None,"module.s",True),
    ("unit assembly alone is outside the CLI assembly selection","Rejected","assembly",None,"unit0000.s",True),
    ("mixed unit assembly without objects or ELF","Rejected","assembly","foreign-unit","unit0000.s",True),
    ("mixed bootstrap assembly without objects or ELF","Rejected","assembly","foreign-start","start.s",True),
    ("genuine module object and partition without ELF","Accepted","object",None,"unit0000.o",True),
    ("foreign unit source versus genuine module object","Rejected","object","foreign-unit","unit0000.o",True),
    ("foreign object with its true digest versus retained MIR","Rejected","object","foreign-unit-object","unit0000.o",True),
    ("external ELF summary","Rejected","elf","proof-image",None,False),
    ("external W4 verdict","Rejected","elf","proof-w4",None,False),
    ("external partition verdict","Rejected","elf","proof-partition",None,False),
)


def run():
    global BASELINE
    BASELINE=trust()
    rows=[]
    for name,expected,stage,change,selected,subset in CASES:
        observed=specimen(stage,change,selected,subset)
        rows.append({"case":name,"expected":expected,**observed})
    with tempfile.TemporaryDirectory(prefix="aura-w6-record-integrity-") as tmp:
        report=evidence.save({"status":"Unknown","reason":"synthetic regression datum"},tmp)
        key=report["validationID"];p=Path(tmp)/"reports"/(key+".json")
        p.write_bytes(wire(dict(report,reason="modified after publication")))
        try:evidence.fetch(tmp,key)
        except Issue as exc:status,code=exc.status,exc.code
        else:status,code="Accepted",None
        rows.append({"case":"externally altered stored report","expected":"Rejected","status":status,"code":code})
    ident=versions()
    for name,actual in (("Python",sys.executable),("GNU objdump",shutil.which("objdump"))):
        field="python" if name=="Python" else "gnuObjdump"
        digest="sha256:"+hashlib.sha256(Path(actual).read_bytes()).hexdigest()
        rows.append({"case":"current "+name+" executable","expected":"Accepted","status":"Accepted" if digest==ident[field] else "Rejected","sha256":digest})
    libs=ident.get("schemaLibraries",{})
    for name in ("attrs","rpds-py","referencing","jsonschema","jsonschema-specifications"):
        supplied=libs.get(name,{})
        rows.append({"case":"current schema library "+name,"expected":"Accepted","status":"Accepted" if supplied.get("version") and supplied.get("code") else "Unknown",
                     "witness":supplied})
    return rows


def main():
    results=run()
    fail=[r["case"] for r in results if r["status"]!=r["expected"]]
    previous=json.loads(OUTPUT.read_bytes()) if OUTPUT.is_file() else {}
    history=previous.get("observedBeforeCorrections",[])
    for row in previous.get("cases",[]):
        if row["status"]!=row["expected"] and row not in history:
            history.append(row)
    report={"status":"Rejected" if fail else "Accepted","failed":fail,"cases":results,
            "observedBeforeCorrections":history, "scopeClarification":"The assembly-stage artifact is module.s. Individual startup and partition assembly participate in the object stage with the ET_REL witnesses.", "trustBoundary":"Evidence reuse assumes the validator owner's protected store. Self-hashes identify content and do not establish third-party authority."}
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_text(json.dumps(report,indent=2)+"\n",encoding="utf8")
    print(json.dumps({"cases":len(results),"contradictions":fail}))
    return bool(fail)


if __name__=="__main__":
    raise SystemExit(main())

