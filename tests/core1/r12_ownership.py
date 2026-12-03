"""Check transfers and refusals on actual VMM types, including physical cleanup events."""
import copy
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT,load,sha

BASE=ROOT/"examples/virtual-memory"
PROBE=ROOT/"tests/core1/r12_ownership_probe.c"
OUTPUT=ROOT/"build/core1/r12/owner-transfer"


def model():
    project=load(BASE/"owner-project.cj1")
    # The same declared fields and real transfer paths as the qualification manager.
    project["modules"]=[load(ROOT/"examples/physical-memory/allocator.cj1"),
                        load(BASE/"entries.cj1"),load(BASE/"owner-transfer.cj1")]
    return project


def build(path,output):
    proc=subprocess.run(["sh",ROOT/"aura","build",path,"--output",output],capture_output=True,timeout=90)
    assert not proc.stderr,proc.stderr.decode()
    return proc.returncode,json.loads(proc.stdout)


def execute(exe,expected):
    p=subprocess.run([exe],capture_output=True,timeout=15)
    assert p.returncode==0,(p.returncode,p.stdout.hex(),p.stderr.hex())
    words=[x for x, in struct.iter_unpack("<Q",p.stdout)]
    assert words==expected,(expected,words)
    return p.stderr


def observe(image,work,forced,expected):
    ir=Path(str(image)+".build")
    link=load(ir/"runtime-link.json")
    obj=work/("probe"+str(forced)+".o")
    result=work/("observed"+str(forced))
    subprocess.run(["cc",*link["ccFlags"],"-DFORCE_REFUSAL="+str(forced),PROBE,"-o",obj],check=True)
    subprocess.run(["ld",*link["ldFlags"],"-T",ROOT/"native/core1-compiler/allocation.ld",
                    "--wrap=aura_r11_reserve","--wrap=aura_r11_drop",ir/"structured.o",ir/"structured-runtime.o",
                    obj,"-o",result],check=True)
    raw=execute(result,expected)
    events=[(chr(a),identity) for a,identity in struct.iter_unpack("BB",raw)]
    acquired=set()
    released=set()
    growth=False
    for op,identity in events:
        if op=="A":
            assert identity and identity not in acquired
            acquired.add(identity)
        elif op=="G":
            assert identity in acquired-released
            growth=True
        elif op=="D":
            assert identity in acquired-released
            released.add(identity)
        else:
            assert op=="F" and forced==1
    assert acquired==released and len(acquired)==(1 if forced else 4),events
    assert growth==bool(not forced) and events.count(("F",0))==forced
    return {"elf":sha(result),"probeObject":sha(obj),"words":expected,"events":events}


def main():
    source=model()
    OUTPUT.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        input_path=work/"test.cj1"
        code,receipt=build(BASE/"owner-project.cj1",OUTPUT)
        assert code==0 and receipt["published"],receipt
        manifest=Path(str(OUTPUT)+".manifest.json")
        before=sha(OUTPUT),sha(manifest)
        normal=[1,4,13,17,17,0]
        assert execute(OUTPUT,normal)==b""
        accepted=observe(OUTPUT,work,0,normal)
        refused=observe(OUTPUT,work,1,[0,4,1])
        u0=["as","USize",0]
        items=[
            ("copy-owner", [["set","saved","space.tables"]],"OwnerCopy"),
            ("read-after-move",[["set","saved",["move","space.tables"]],["do",["len","space.tables"]]],"UseAfterMove"),
            ("partial-record",[["set","saved",["move","space.tables"]],["do",["move","space"]]],"UseAfterMove"),
            ("move-in-one-branch",[["if",True,[["set","saved",["move","space.tables"]]],[]],
                                    ["do",["len","space.tables"]]],"UseAfterMove"),
            ("loop-loses-owner",[["while",False,[["set","saved",["move","space.tables"]]]]],"LoopOwnership"),
            ("scoped-borrow",[["with.elem","space.tables",u0,"item",[["drop","space"]]]],"BorrowConflict"),
            ("active-slice",[["with.slice","fixed",u0,u0,"view",[["drop","fixed"]]]],"BorrowConflict"),
            ("missing-case",[["match","result",[["Created",[]]]]],"NonExhaustiveMatch"),
            ("copy-element",[["do",["get","space.tables",u0]]],"OwnerCopy"),
            ("array-length-mutation",[["pop","fixed"]],"ExpectedVector"),
            ("index-consumes-owner",
             [["do",["reserve","space.tables",["call","consumeForIndex",["move","space"]]]]],"BorrowConflict"),
            ("remove-index-consumes-owner",
             [["remove","space.tables",["call","consumeForIndex",["move","space"]]]],"BorrowConflict"),
            ("assignment-invalidates-target",
             [["set",["member",["at","space.tables",u0],"level"],["call","emptyTables","space"]]],"BorrowConflict"),
        ]
        errors={}
        for case,stmts,diagnostic in items:
            bad=copy.deepcopy(source)
            bad["modules"][-1]["functions"][-1]["body"]=stmts+[["return",0]]
            if case in ("index-consumes-owner","remove-index-consumes-owner"):
                bad["modules"][-1]["functions"].append({"id":"consumeForIndex","params":[["space","AddressSpace"]],
                                                        "locals":[],"result":"USize","body":[["return",u0]]})
            if case=="assignment-invalidates-target":
                bad["modules"][-1]["functions"].append({"id":"emptyTables","params":[["s","AddressSpace","mut"]],
                    "locals":[],"result":"U64","body":[["set","s.tables",["empty","Vec<TableImage>"]],["return",0]]})
            input_path.write_text(json.dumps(bad,separators=(",",":")))
            code,answer=build(input_path,OUTPUT)
            assert code==1 and not answer["published"] and answer["diagnostics"][0]["code"]==diagnostic,(case,answer)
            assert (sha(OUTPUT),sha(manifest))==before
            errors[case]=diagnostic
    evidence={"status":"Accepted","source":sha(BASE/"owner-transfer.cj1"),"types":sha(BASE/"entries.cj1"),
              "elf":before[0],"buildID":receipt["buildID"],"manifest":before[1],"observer":sha(PROBE),
              "objects":load(Path(str(OUTPUT)+".build/runtime-link.json"))["objectHashes"],
              "native":normal,"observation":accepted,"forcedRefusal":refused,"rejections":errors}
    (ROOT/"evidence/core1/r12-ownership.json").write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n")
    print("Accepted",before[0],"live nested mappings",accepted["events"],"refusal",refused["events"])


if __name__=="__main__":
    main()
