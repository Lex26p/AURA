"""SH3 owner reference, native consumer, external R16 and repeatable publication."""
import argparse
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from sh2_products import PROJECT, ROOT, load, save, sha, state
from sh2_review import run_archived_input
from sh3_harness import cli,events
from sh2_golden import encode,sha as digest

PINS = ROOT/"evidence/self-hosting/sh3-products.json"
PRIOR = ROOT/"evidence/self-hosting/sh2-qualification.json"
GOLD = ROOT/"evidence/self-hosting/sh3-golden.json"


def build(source,out,flags,**options):
    return cli(["build",source,"--output",out,*flags],**options)


def verify(out,expected_id,**options):
    return cli(["verify",out,"--source",PROJECT,"--build-id",expected_id],**options)


def owner(work,component,probe):
    old=load(PRIOR)["commands"]["products"]["result"]["T9"]["controlled"]
    result={"format":"AURA.SH3.ReferenceProducts/1","sourceHash":sha(PROJECT)}
    for role,flags in (("ordinary",[]),("observed",["--sh2-component",probe]),("indexed",["--sh3-index",component])):
        out=work/role/"program"
        produced=build(PROJECT,out,flags)
        material=state(out)
        assert material["elf"]==old["elf"]
        keys=("semantic-plan.json","sir.json")
        for key in keys:
            assert material["files"][key]==old["files"][key]
        checked=verify(out,produced["buildID"])
        result[role]={"buildID":checked["buildID"],"root":checked["root"],"elf":material["elf"],
                      "ir":{k:material["files"][k] for k in keys}}
    assert len({result[k]["buildID"] for k in ("ordinary","observed","indexed")})==3
    return result


def qualification(work,component,probe):
    expected=load(PINS)
    assert expected["sourceHash"]==sha(PROJECT)
    index=["--sh3-index",component]
    root=work/"one"/"program"
    guard=work/"guard"
    def positive(out,role,flags,*,hooks=None):
        built=build(PROJECT,out,flags,hooks=hooks)
        material=state(out)
        pin=expected[role]
        assert material["elf"]==pin["elf"] and built["buildID"]==material["buildID"]==pin["buildID"],(role,built,pin)
        assert all(material["files"][name]==digest for name,digest in pin["ir"].items())
        checked=verify(out,pin["buildID"])
        assert checked["root"]==pin["root"] and checked["artifactHash"]==pin["elf"]
        return material
    ordinary=positive(root,"ordinary",[])
    poison=build(PROJECT,root,[],expected="SH3TestLegacyRegistration",hooks=(guard,"poison"))
    assert not poison["published"] and state(root)==ordinary
    assert any(e=={"event":"legacy","module":"memoryMap"} for e in events(guard))
    observed=positive(root,"observed",["--sh2-component",probe])
    assert "sh2-module.json" in observed["files"]
    base=positive(root,"indexed",index,hooks=(guard,"poison"))
    trace=events(guard)
    assert [r["module"] for r in trace if r["event"]=="legacy"]==["buddy","console"],trace
    observed_rows,=[r["rows"] for r in trace if r["event"]=="consumer"]
    oracle=load(GOLD)["cases"]["original"]["rows"]
    ir=Path(str(root)+".build")
    receipt=load(ir/"sh3-index.json")
    assert observed_rows==receipt["reply"]["declarations"]==load(ir/"sh3-definitions.json")["declarations"]==oracle
    assert receipt["result"]["status"]=="Accepted"
    execution=run_archived_input(root)
    faults={}
    for mode,code in (("bad-ref","SH3WireReference"),("swap","SH3WireReference"),
                      ("absent","SH3WireFrame"),("damaged","SH3WireFrame")):
        rejected=build(PROJECT,root,index,expected=code,hooks=(guard,mode))
        assert any(e.get("mode")==mode and e["event"]=="delivered" and e["bytes"] for e in events(guard))
        assert not rejected["published"] and state(root)==base
        faults[mode]={"expected":code,"actual":rejected["diagnostics"][0],"exit":1}
    pin=expected["indexed"]["buildID"]
    rejected=build(PROJECT,root,["--sh3-index",probe],expected="ComponentAdmission")
    assert state(root)==base and rejected["diagnostics"][0]["sh3Invocation"]=="not-started"
    faults["unadmitted"]={"expected":"ComponentAdmission","actual":rejected["diagnostics"][0],"exit":1}
    damage={}
    for filename,code in (("sh3-definitions.json","SH3IndexIdentity"),("sh3-index.json","SH3ReceiptIdentity"),
                          ("structured.o","ObjectIdentity"),("program","ELFIdentity")):
        copied=work/code/"program"
        copied.parent.mkdir()
        shutil.copyfile(root,copied)
        shutil.copyfile(str(root)+".manifest.json",str(copied)+".manifest.json")
        shutil.copytree(ir,str(copied)+".build")
        target=copied if filename=="program" else Path(str(copied)+".build")/filename
        original=sha(target)
        if filename.endswith(".json"):
            record=load(target)
            if filename=="sh3-index.json":
                record["inputHash"]="sha256:"+"0"*64
            else:
                record["declarations"][0]["ref"]=1
            save(target,record)
        else:
            data=bytearray(target.read_bytes())
            data[-1]^=1
            target.write_bytes(data)
        refusal=verify(copied,pin,expected=code)
        assert refusal["stage"]=="consistency" and state(root)==base
        damage[filename]={"before":original,"after":sha(target),"expected":code,"actual":refusal["diagnostics"][0]["code"],"exit":1}
    # Give a well-formed counterfeit fresh file hashes, so that Verify must inspect
    # the actual typed index. Python's True == 1 is insufficient here.
    forgery=work/"SH3ReceiptIdentity"/"program"
    parts=Path(str(forgery)+".build")
    claim=load(ir/"sh3-index.json")
    claim["result"]["declarations"][1]["ref"]=True
    claim["resultHash"]=digest(encode(claim["result"]))
    (parts/"sh3-definitions.json").write_bytes(encode(claim["result"]))
    (parts/"sh3-index.json").write_bytes(encode(claim))
    metadata=Path(str(forgery)+".manifest.json")
    manifest=load(metadata)
    for k in ("sh3-definitions.json","sh3-index.json"):
        manifest["intermediates"][k]=sha(parts/k)
    metadata.write_bytes(encode(manifest))
    typed=verify(forgery,pin,expected="SH3IndexIdentity")["diagnostics"][0]
    assert typed.get("definition")=="published definitions",typed
    damage["rehashedBooleanReference"]={"expected":"SH3IndexIdentity","actual":typed,"exit":1,
                                        "unchangedELF":sha(forgery)}
    after=state(root)
    assert after==base and verify(root,pin)["status"]=="Accepted" and run_archived_input(root)==execution
    assert positive(root,"ordinary",[])==ordinary
    second=positive(work/"two"/"program","indexed",index)
    repeat=positive(root,"indexed",index)
    assert second==repeat==base
    return {"T4":{"guardControl":poison["diagnostics"][0],"events":trace,"module":receipt["module"],
                  "index":receipt["result"],"inputHash":receipt["inputHash"],"outputHash":receipt["reply"]["outputHash"],
                  "plan":base["files"]["semantic-plan.json"],"sir":base["files"]["sir.json"],"execution":execution},
            "T7":{"expectedBuildID":pin,"productVerify":verify(root,pin),"damage":damage,"faults":faults,
                  "before":base,"after":after,"previousExecution":execution,"ordinaryRecovery":ordinary["buildID"]},
            "T8":{"ordinary":ordinary["buildID"],"observed":observed["buildID"],"indexed":base["buildID"],"elf":base["elf"]},
            "T9":{"clean1":base,"clean2":second,"repeat":repeat,"allArtifactsEqual":True,
                  "historicalExpected":expected["indexed"]["ir"]}}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--component",type=Path,required=True)
    p.add_argument("--sh2-component",type=Path,required=True)
    action=p.add_mutually_exclusive_group(required=True)
    action.add_argument("--issue-products",type=Path)
    action.add_argument("--output",type=Path)
    a=p.parse_args()
    with TemporaryDirectory(prefix="sh3-products-") as directory:
        args=(Path(directory),a.component.absolute(),a.sh2_component.absolute())
        if a.issue_products:
            assert not a.issue_products.exists(),"supply a new reference file"
            save(a.issue_products,owner(*args))
        else:
            save(a.output,qualification(*args))
    print("SH3 product identities and R16 checked")
