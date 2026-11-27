"""Single-site negative experiments against saved W5 artifacts, including rehashed mutations."""
import json
from copy import deepcopy
from pathlib import Path

from w6.canonical import digest, wire
from w6.common import Issue, sha
from w6.ir import check


ROOT=Path(__file__).resolve().parents[2]
FIXTURES=ROOT/"w5/artifacts/programs"
OUTPUT=ROOT/"w6/results/ir-faults.json"

# Test ID -> (fixture, stage, required rejection). The exact diagnostic is part of the experiment.
CASES={
    "source-type":("H-records","frontend","SourceType"),
    "source-op":("F-modules","frontend","SourceOperation"),
    "source-effect":("L-external","frontend","SourceEffect"),
    "source-reference":("I-ownership","frontend","SourceReference"),
    "source-contract":("A-hello","frontend","SourceContract"),
    "source-revision":("A-hello","frontend","RevisionID"),
    "sir-operand":("B-arithmetic","sir","SIROperand"),
    "sir-type":("B-arithmetic","sir","SIRType"),
    "sir-error":("B-arithmetic","sir","SIRError"),
    "sir-effect":("L-external","sir","SIREffect"),
    "sir-origin":("I-ownership","sir","SIROrigin"),
    "sir-loan":("I-ownership","sir","BorrowAcquisition"),
    "oir-edge":("B-arithmetic","oir","CFGEdge"),
    "oir-target":("B-arithmetic","oir","CFGTarget"),
    "oir-memory":("I-ownership","oir","Dependency.memory"),
    "oir-error":("B-arithmetic","oir","Dependency.error"),
    "oir-ssa":("B-arithmetic","oir","SSAOperand"),
    "oir-publication":("B-arithmetic","oir","Dependency.publication"),
    "mir-register":("B-arithmetic","mir","MachineReadUndefined"),
    "mir-instruction":("B-arithmetic","mir","MachineNumericResult"),
    "mir-overflow":("B-arithmetic","mir","MachineNumericResult"),
    "mir-slot":("I-ownership","mir","StackSlot"),
    "mir-abi":("F-modules","mir","MachineABI"),
    "mir-target":("B-arithmetic","mir","MachineBranch"),
}


def get(doc,path):
    for item in path:
        doc=doc[item]
    return doc


def walk(obj,path=()):
    yield path,obj
    if isinstance(obj,dict):
        for name,child in obj.items():yield from walk(child,(*path,name))
    if isinstance(obj,list):
        for i,child in enumerate(obj):yield from walk(child,(*path,i))


def select(doc, predicate):
    return next((p,v) for p,v in walk(doc) if isinstance(v,dict) and predicate(v))


def change(doc,case):
    def find(pred, suffix):
        path,_=select(doc,pred)
        return (*path,*suffix)
    node=lambda ident: (lambda row: row.get("id")==ident and "origin" in row)
    if case=="source-type":
        p=find(lambda r:"nominal" in r,("nominal","def")); new="MissingType"
    elif case=="source-op":
        p=find(lambda r:r.get("op")=="call",("op",));new="unregistered.operation"
    elif case=="source-effect":
        p=find(lambda r:bool(r.get("effects")) and "parameters" in r,("effects",));new=[]
    elif case=="source-reference":
        p=find(lambda r:r.get("op")=="move",("args",0,"node"));new="absent"
    elif case=="source-contract":
        p=find(lambda r:"ensures" in r,("result",));new="U32"
    elif case=="source-revision":
        p=(0,"revisionID");new="sha256:"+"1"*64
    elif case=="sir-operand":
        p=find(node("plus"),("operands",1,"value"));new={"u8":13}
    elif case=="sir-type":
        p=find(node("product"),("type",));new={"result":"U8.Overflow"}
    elif case=="sir-error":
        p=find(node("product"),("errors",));new=[]
    elif case=="sir-effect":
        p=find(node("notice"),("effects",));new=[]
    elif case=="sir-origin":
        p=find(node("loan"),("origin","node"));new="original"
    elif case=="sir-loan":
        p=find(node("loan"),("memory","after"));new=get(doc,(*p[:-1],"before"))
    elif case=="oir-edge":
        p=("functions",0,"edges",0);new=None
    elif case=="oir-target":
        p=("functions",0,"edges",0,"to");new="entry"
    elif case=="oir-memory":
        p=find(node("op:observed"),("dependencies","memory"))
        new=[r for r in get(doc,p) if r["kind"]!="reaching-write"]
    elif case=="oir-error":
        p=find(node("op:product"),("dependencies","error"));new=[]
    elif case=="oir-ssa":
        p=find(node("op:product"),("operands",0,"value"));new="lit:u32:0"
    elif case=="oir-publication":
        p=find(node("op:unexpected"),("dependencies","publication"))
        new=[r for r in get(doc,p) if r["kind"]!="return-context"]
    elif case=="mir-slot":
        p=("functions",0,"plan","slots")
        p=(*p,next(iter(get(doc,p))),"offset");new=65535
    elif case=="mir-abi":
        p=find(lambda r:len(r.get("arguments",[]))==9 and "stackBytes" in r,("arguments",6,"offset"));new=48
    elif case=="mir-target":
        p=find(lambda r:r.get("mnemonic")=="jmp",("operands",0))
        current=get(doc,p)
        new=next(b["label"] for b in doc["functions"][0]["blocks"] if b["label"]!=current)
    else:
        is_checked=lambda n:n.get("origin",{}).get("sourceOp")=="u8.add.checked"
        if case=="mir-register":
            p=find(lambda n:is_checked(n) and n.get("mnemonic")=="mov" and n["operands"][0]=="eax" and
                   n["operands"][1]=="ebx",("operands",1));new="ecx"
        elif case=="mir-instruction":
            p=find(lambda n:is_checked(n) and n.get("mnemonic")=="add",("mnemonic",));new="sub"
        elif case=="mir-overflow":
            p=find(lambda n:is_checked(n) and n.get("mnemonic")=="cmp",("operands",1));new="eax"
        else:raise AssertionError(case)
    parent=get(doc,p[:-1]); old=deepcopy(parent[p[-1]])
    if case=="oir-edge":del parent[p[-1]]
    else:parent[p[-1]]=deepcopy(new)
    if case.startswith("mir-") and case not in ("mir-slot","mir-abi"):
        # Only the test mutator uses W4 metadata to create a coherent changed instruction.
        # The W6 verifier derives its semantic verdict before consulting the W4 supplement.
        from w4.isa import describe
        row=get(doc,p[:p.index("instructions")+2])
        row.update(describe(row["mnemonic"],row["operands"]))
        row["origin"]["machineOp"]=row["opID"]
    return p,old,new


def readdress(package):
    pj=package["project"];pid=pj["id"]
    for m,r in zip(package["modules"],package["snapshot"]["records"],strict=True):
        r["hash"]=digest("record",{"kind":"module","owner":pid,"value":m})
    package["revision"]["root"]=digest("root",package["snapshot"])
    package["revisionID"]=digest("revision",package["revision"])


def trial(case,fixture,stage,code):
    folder=FIXTURES/fixture/(fixture+".build")
    m=json.loads(folder.with_suffix(".manifest.json").read_bytes())
    files={k:(folder/k).read_bytes() for k in ("module.sir","module.oir","module.mir","sources.json")}
    pkgs=json.loads(files["sources.json"])
    filename="sources.json" if stage=="frontend" else "module."+stage
    original=files[filename]
    doc=pkgs if stage=="frontend" else json.loads(original)
    path,old,new=change(doc,case)
    if stage=="frontend":
        if case!="source-revision":readdress(pkgs[0])
        m["revision"]=pkgs[0]["revisionID"];m["root"]=pkgs[0]["revision"]["root"]
        files[filename]=wire(pkgs);m["sourceHash"]=sha(files[filename])
    else:
        key=stage+"Hash"
        doc[key]=digest(stage,{k:v for k,v in doc.items() if k!=key})
        m[key]=doc[key]
        files[filename]=wire(doc)
    m["intermediates"][filename]=sha(files[filename])
    try:
        check(stage,pkgs,files,m)
    except Issue as exc:
        if exc.code!=code or exc.status!="Rejected":raise AssertionError((case,code,exc.code,exc.detail)) from exc
        path_text="/"+"/".join(map(str,path))
        related=[]
        for i in range(1,len(path)+1):
            val=get(doc,path[:i]) if case!="oir-edge" or i<len(path) else old
            if isinstance(val,dict) and any(k in val for k in ("opcode","op","sourceOp","opID")):
                related.append({k:val[k] for k in ("id","op","opcode","opID","sourceOp") if k in val})
        return {"case":case,"fixture":fixture,"stage":stage,"expectedCode":code,"status":exc.status,
                "diagnostic":exc.code,"firstDivergence":exc.detail,"artifact":filename,"singleSitePatch":{
                "path":path_text,"before":old,"after":new,"operation":"delete" if case=="oir-edge" else "replace"},
                "linkedOperations":related,"originalDigest":sha(original),"rehashedArtifact":sha(files[filename]),
                "revisionUnderTest":m["revision"],"rootUnderTest":m["root"],"publishedELF":m["artifactHash"]}
    raise AssertionError("validator admitted "+case)


def run():
    return [trial(case,*args) for case,args in CASES.items()]


if __name__=="__main__":
    rows=run()
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_text(json.dumps({"status":"Accepted","expectedRejections":len(rows),"mutations":rows},indent=2)+"\n",encoding="utf8")
    print(len(rows),"IR/source mutations rejected with their prescribed diagnostics")

