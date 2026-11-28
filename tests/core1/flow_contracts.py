"""Run one R9 search ELF with variable data, check CFG receipts and public rejection paths."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
EXAMPLE=ROOT/"examples/flow/search.cj1"
WORK=ROOT/"build/core1/r9/a1"
DEFAULT=ROOT/"build/core1/r9/compiler/core1c"


def sha(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def build(source,image,compiler):
    proc=subprocess.run(["sh",ROOT/"aura","build",source,"--compiler",compiler,"--output",image],
                        timeout=450,capture_output=True)
    if proc.stderr: raise ValueError(proc.stderr.decode())
    report=json.loads(proc.stdout)
    assert proc.returncode==int(report["status"]!="Accepted"),report
    return report


def invalid(case):
    model=load(EXAMPLE)
    app,search,_=model["modules"]
    entry=app["functions"][0]["blocks"][0]
    find=search["functions"][0]
    first=find["blocks"][0]
    if case=="bad-return":
        first["term"]={"op":"return","value":"zero"}
    elif case=="nonexhaustive":
        entry["term"]["arms"].pop()
    elif case=="wrong-witness":
        entry["ops"][3]["witnesses"]["compare"]="app.forward"
    elif case=="wrong-argument-count":
        entry["ops"][3]["args"].pop()
    elif case=="wrong-argument-type":
        entry["ops"][3]["args"][1]="data"
    elif case=="declared-effects":
        app["functions"][0]["effects"]=["input"]
    elif case=="payload-on-error":
        entry["term"]["arms"][-1]["to"]["args"]=["$payload"]
    elif case=="backedge-owner":
        search["types"].append({"id":"Ticket","version":1,"ownership":"move",
                                "fields":[{"id":"id","type":"U32"}]})
        step=next(b for b in find["blocks"] if b["id"]=="step")
        step["ops"].append({"id":"owner","op":"record","type":{"record":"search.Ticket","version":1},
                            "fields":{"id":"next"}})
    elif case=="borrow-escape":
        search["functions"].append({"id":"leak","version":1,"public":True,"effects":[],
              "params":[{"id":"data","type":{"slice":"U32","region":"input","mode":"read"}}],
              "result":{"slice":"U32","region":"input","mode":"read"},
              "blocks":[{"id":"entry","params":[],"ops":[],"term":{"op":"return","value":"data"}}]})
    elif case=="block-type":
        first["term"]["to"]["args"][0]="target"
    return model


NEGATIVE={"bad-return":"ReturnTypeMismatch","nonexhaustive":"NonExhaustiveMatch",
          "wrong-witness":"WitnessSignatureMismatch","wrong-argument-count":"ArgumentCount",
          "wrong-argument-type":"FlowTypeMismatch","declared-effects":"UndeclaredEffect",
          "payload-on-error":"UnknownLocal","backedge-owner":"UntransferredOwner",
          "borrow-escape":"BorrowEscape","block-type":"BlockArgumentMismatch"}


def run_matrix(image):
    cases=[("empty",12,0,[],[2,0,0]),("found-zero",0,1,[0],[1,0,0]),
           ("missing",7,3,[3,6,9],[2,0,0]),("middle",255,5,[8,4,255,9,255],[1,2,255]),
           ("bounds",19,3,[1,2],[3,0,0]),("early-found-before-bounds",8,999,[8],[1,0,8]),
           ("long",100000,40001,[i+1 for i in range(40000)]+[100000],[1,40000,100000])]
    results=[]
    for name,target,limit,values,expected in cases:
        wire=struct.pack("<"+"I"*(2+len(values)),target,limit,*values)
        run=subprocess.run([image],input=wire,capture_output=True,timeout=20)
        assert run.returncode==0 and not run.stderr and run.stdout==struct.pack("<III",*expected),(name,run)
        results.append({"case":name,"elements":len(values),"target":target,"limit":limit,
                        "inputHash":sha(wire),"result":list(struct.unpack("<III",run.stdout)),"exit":0})
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,default=DEFAULT)
    parser.add_argument("--reuse",action="store_true",help="validate existing published image against current source")
    parser.add_argument("--report",type=Path,default=ROOT/"evidence/core1/r9-a1.json")
    args=parser.parse_args()
    WORK.mkdir(exist_ok=True,parents=True)
    image=WORK/"search"
    if not args.reuse:
        verdict=build(EXAMPLE,image,args.compiler)
        assert verdict["published"] and verdict["status"]=="Accepted",verdict
    manifest_path=Path(str(image)+".manifest.json")
    m=load(manifest_path); ir=Path(str(image)+".build")
    assert load(ir/"resolved.cj1")==load(EXAMPLE) and m["compiler"]["artifactHash"]==sha(args.compiler.read_bytes())
    assert m["artifactHash"]==sha(image.read_bytes())
    assert all(sha((ir/k).read_bytes())==h for k,h in m["intermediates"].items())
    old_manifest=sha(manifest_path.read_bytes())
    plan=load(ir/"semantic-plan.json")
    receipt=load(ir/"runtime-link.json")
    search,=[f for f in plan["functions"] if f["definition"]=="search.find"]
    graph=receipt["functions"][search["id"]]
    assert graph["oirBackedges"] and graph["sourceSuccessors"]["step"]==["loop"]
    assert search["witnesses"]=={"compare":"app.same"} and graph["calls"]
    nominal,=[f for f in plan["functions"] if f["definition"]=="app.choose"]
    assert nominal["witnesses"]=={"compare":"app.equalHit"}
    assert plan["types"][nominal["typeArgs"][0]]["words"]==2
    assert plan["types"]["app.Envelope@1"]["words"]==4
    results=run_matrix(image)
    neg=[]
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        for n,code in NEGATIVE.items():
            path=Path(tmp)/(n+".cj1")
            path.write_text(json.dumps(invalid(n),sort_keys=True,separators=(",",":")),encoding="utf8")
            v=build(path,image,args.compiler)
            assert (not v["published"] and v["status"]=="Rejected" and v["stage"]=="flow" and
                    v["lastAccepted"]=="frontend" and [d["code"] for d in v["diagnostics"]]==[code]),(n,v)
            assert sha(image.read_bytes())==m["artifactHash"] and sha(manifest_path.read_bytes())==old_manifest
            neg.append({"case":n,"source":sha(path.read_bytes()),"diagnostics":v["diagnostics"],
                        "lastAccepted":v["lastAccepted"],"published":False,"previousUnchanged":True})
    output={"format":"AURA.Core1.FlowAcceptance/1","status":"Accepted","source":sha(EXAMPLE.read_bytes()),
            "elf":m["artifactHash"],"buildID":m["buildID"],"manifest":old_manifest,"compiler":m["compiler"],
            "plan":m["dataFlow"]["plan"],"carrier":m["dataFlow"]["carrier"],"backend":m["backend"],
            "artifacts":m["intermediates"],"runtimeLink":m["dataFlow"]["runtimeLink"],
            "searchLoop":graph,"searchWitness":search["witnesses"],"compositeWitness":nominal["witnesses"],
            "runs":results,"negative":neg}
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(output,sort_keys=True,indent=2)+"\n",encoding="utf8")
    print(f"Accepted {len(results)} runs of one ELF, {len(neg)} independent CLI refusals, {output['elf']}")


if __name__=="__main__":
    main()

