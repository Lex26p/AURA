"""Qualify structural changes through JSON requests; independently inspect and run delivered files."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import time
from zipfile import ZipFile

from allocation_package import canonical, digest, write_archive
from r16_suite import EVIDENCE, PROJECTS, ROOT, control, load, sha


OUT=ROOT/"build/core1/r17/qualification"
BASELINE="7efb8de0124f74de71ad6b6d933014c1c484d404"


class Session:
    def __init__(self,work,source):
        self.store=work/"workspace"
        self.origin=source
        self.rev=None
        self.events=[]
        self.transactions=[]

    def call(self,action,expected=None,**args):
        request={"action":action,**args}
        if action in ("Patch","Validate"):
            request.setdefault("baseRevision",self.rev)
        proc=subprocess.run(["sh",ROOT/"aura-ai","--workspace",self.store],input=canonical(request),
                            capture_output=True,timeout=600)
        assert not proc.stderr,(action,proc.stderr[:1500])
        response=json.loads(proc.stdout)
        if expected:
            codes=[d["code"] for d in response["diagnostics"]]
            assert proc.returncode==1 and codes==[expected],(request,response)
            assert os.readlink(self.store/"current")=="revisions/"+self.rev[7:]
            self.events.append({"action":action,"code":expected,"revisionIntact":True})
            return response["diagnostics"][0]
        assert proc.returncode==0 and response["status"]=="Accepted",(action,response)
        result=response["result"]
        self.events.append({"action":action,"revision":response["revision"]})
        if action in ("Init","Patch"):
            self.rev=response["revision"]
            self.transactions.append({"request":request,"revision":self.rev,"buildID":result["buildID"],
                                      "elf":result["artifactHash"],"analysis":result["analysis"],
                                      "incremental":result["incremental"]})
        return result

    def find(self,name,kind):
        results=self.call("Query",relation="find",kind=kind,name=name)
        assert results["total"]==1,(name,results)
        return results["items"][0]

    def ops(self,fn):
        result=self.call("Query",relation="operations",id=fn["id"],limit=1000,
                         fields=["id","name","sourcePath","hash","parent"])
        return result["items"]

    @property
    def directory(self):
        return (self.store/"current").resolve()

    def document(self):
        raw=load(self.directory/"source/project.cj1")
        modules=[]
        for row in raw["modules"]:
            if "source" in row:
                modules.append(load(self.directory/"source"/row["source"]))
            elif "example" in row:
                modules.append(load(ROOT/"examples"/row["example"]))
            else:
                modules.append(row)
        return {**raw,"modules":modules}


def by_name(model):
    return {fn["id"]:fn for module in model["modules"] for fn in module["functions"]}


def physical(s,work):
    fn=s.find("mapEarlier","function")
    detail=s.call("Get",id=fn["id"],body=True)
    assert detail["item"]["signature"]["result"]=="Bool"
    deps=s.call("Query",relation="dependencies",id=fn["id"])
    assert deps["items"]
    comparison=next(r for r in s.ops(fn) if r["name"]=="<")
    ret=next(r for r in s.ops(fn) if r["name"]=="return")
    before=s.document()
    module=s.find("memoryMap","module")
    helper={"id":"addressesBefore","params":[["first","U64"],["second","U64"]],"result":"Bool","locals":[],
            "body":[["return",["<","first","second"]]]}
    changes=[{"op":"add","target":module["id"],"kind":"function","value":helper},
             {"op":"replace","target":comparison["id"],"expect":{"hash":comparison["hash"]},
              "value":["call","addressesBefore","a.start","b.start"]}]
    start=s.rev
    preview=s.call("Validate",changes=changes)
    assert not preview["published"] and s.rev==start and s.document()==before
    result=s.call("Patch",changes=changes,compareFull=True,reason="Extract the address comparison")
    new=s.find("addressesBefore","function")
    assert by_name(s.document())["mapEarlier"]["body"]==[["return",["call","addressesBefore","a.start","b.start"]]]
    assert all(by_name(s.document())[k]==v for k,v in by_name(before).items() if k!="mapEarlier")
    assert next(r["id"] for r in s.ops(fn) if r["name"]=="return")==ret["id"]
    s.call("Get",expected="StaleID",id=comparison["id"])
    calls=s.call("Query",relation="calls",id=new["id"])
    assert calls["total"]>=1
    refs=result["incremental"]["reference"]
    assert refs["identical"] and result["analysis"]["reused"]
    assert result["incremental"]["objects"]["reused"]
    generic=s.find("mapSort","function")
    entry=by_name(s.document())["mapSort"]["body"][0]
    first=next(r for r in s.ops(generic) if r["sourcePath"]==[0])
    result=s.call("Patch",changes=[{"op":"insert","target":first["id"],"after":False,"value":entry}],
                  reason="Exercise one generic instantiation")
    specs=result["analysis"]["specializations"]
    assert specs["analyzed"] and len(specs["analyzed"])==len(set(specs["analyzed"]))
    assert next(r["sourcePath"] for r in s.ops(generic) if r["id"]==first["id"])==[1]
    return {"scenarios":[1,2,6,8],"helper":new["id"],"untouchedReturn":ret["id"],"invalidatedInstances":specs}


def virtual(s,work):
    state=s.find("VmState","type")
    before=s.call("Get",id=state["id"])["item"]["semantic"]["layout"]
    affected=s.call("Query",relation="impact",id=state["id"])
    assert affected["items"]
    s.call("Patch",changes=[{"op":"add","target":state["id"],"kind":"field","value":["auditTag","U64"]}],
           reason="Extend the VMM state")
    after=s.call("Get",id=state["id"])["item"]["semantic"]["layout"]
    assert after["offsets"][:-1]==before["offsets"] and after["offsets"][-1]==before["size"]
    assert after["size"]==before["size"]+8 and after["align"]==before["align"]
    return {"scenarios":[5],"type":state["id"],"before":before["size"],"after":after["size"],
            "offset":after["offsets"][-1],"affected":affected["total"]}


def elf(s,work):
    fn=s.find("fits","function")
    original=s.document()
    uses=s.call("Query",relation="calls",id=fn["id"])
    assert uses["items"]
    s.call("Patch",changes=[{"op":"rename","target":fn["id"],"name":"rangeFits"}],reason="Rename the bounds predicate")
    assert s.find("rangeFits","function")["id"]==fn["id"]
    def calls(node,name):
        if isinstance(node,list):
            return int(len(node)>1 and node[:2]==["call",name])+sum(calls(v,name) for v in node)
        if isinstance(node,dict):
            return sum(calls(v,name) for v in node.values())
        return 0
    assert calls(original,"fits")==calls(s.document(),"rangeFits")>0 and calls(s.document(),"fits")==0
    return {"scenarios":[3],"logicalID":fn["id"],"updatedCalls":calls(original,"fits")}


def scheduler(s,work):
    f=s.find("taskOffset","function")
    s.call("Patch",changes=[{"op":"visibility","target":f["id"],"value":"public"}],
           reason="Publish the task-record offset contract")
    impact=s.call("Query",relation="dependents",id=f["id"])
    assert impact["items"]
    before=s.rev
    # The additional formal would invalidate all existing two-argument calls.
    bad=s.call("Validate",expected="ValidationFailed",changes=[{"op":"signature","target":f["id"],
               "value":{"params":[["task","U64"],["column","U64"],["extra","U64"]]}}])
    assert s.rev==before and "CallArity" in str(bad)
    return {"scenarios":[4],"publicID":f["id"],"dependents":impact["total"],"rejection":bad}


def regions(s,work):
    fn=s.find("headerMagic","function")
    ret=next(r for r in s.ops(fn) if r["name"]=="return")
    s.call("Patch",changes=[{"op":"replace","target":ret["id"],"value":["return",["+",3550883050790475073,0]]}],
           reason="Retain header magic through equivalent arithmetic")
    live=next(r for r in s.ops(fn) if r["name"]=="return")
    valid={"op":"argument","target":live["id"],"index":0,"value":3550883050790475073}
    typed={"op":"argument","target":live["id"],"index":0,"value":["int","I64","1"]}
    base=s.rev
    snapshots={p.name:sha(p) for p in (s.directory/"source").iterdir()}
    s.call("Patch",expected="StaleID",changes=[valid,{"op":"remove","target":ret["id"]},typed])
    failed=s.call("Patch",expected="ValidationFailed",changes=[valid,typed])
    assert failed["compilerDiagnostics"] and s.rev==base
    s.call("Patch",expected="RevisionConflict",baseRevision=s.transactions[0]["revision"],changes=[valid])
    assert snapshots=={p.name:sha(p) for p in (s.directory/"source").iterdir()}
    # Change the owner input only after materialization of the private candidate.
    raw=s.origin.read_bytes()
    proc=subprocess.Popen(["sh",ROOT/"aura-ai","--workspace",s.store],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    proc.stdin.write(canonical({"action":"Patch","baseRevision":base,"changes":[valid]}))
    proc.stdin.close()
    try:
        deadline=time.monotonic()+90
        while not list(s.store.glob(".transaction-*/bundle/source/project.cj1")):
            assert proc.poll() is None and time.monotonic()<deadline
            time.sleep(.01)
        s.origin.write_bytes(raw+b" ")
        response=json.loads(proc.stdout.read())
        assert proc.wait(timeout=180)==1 and response["diagnostics"][0]["code"]=="RevisionConflict",response
        assert os.readlink(s.store/"current")=="revisions/"+base[7:]
    finally:
        s.origin.write_bytes(raw)
        if proc.poll() is None:
            proc.kill()
        proc.wait()
    def compete(label):
        req={"action":"Patch","baseRevision":base,"changes":[valid],"reason":label}
        run=subprocess.run(["sh",ROOT/"aura-ai","--workspace",s.store],input=canonical(req),capture_output=True,timeout=600)
        return json.loads(run.stdout)
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies=list(pool.map(compete,("candidate A","candidate B")))
    assert sorted(r["status"] for r in replies)==["Accepted","Rejected"]
    winner=next(r for r in replies if r["status"]=="Accepted")
    assert next(r for r in replies if r["status"]=="Rejected")["diagnostics"][0]["code"]=="RevisionConflict"
    s.rev=winner["revision"]
    return {"scenarios":[7],"negative":{"6":"RevisionConflict","9":"RevisionConflict","19":"RevisionConflict",
            "20":failed["code"]},"baseIntact":(s.store/"revisions"/base[7:]).is_dir(),"active":s.rev}


def qualify(name):
    with TemporaryDirectory(prefix="aura-r17-"+name+"-") as tmp:
        work=Path(tmp)
        release,source=PROJECTS[name]
        imported=work/"inputs"
        shutil.copytree((ROOT/source).parent,imported)
        s=Session(work,imported/"project.cj1")
        s.call("Init",source=str(s.origin))
        print(name,"initialized",flush=True)
        outline=s.call("Inspect",limit=2)
        assert "body" not in outline["items"][0] and len(outline["items"])<=2
        result={"physical":physical,"virtual":virtual,"regions":regions,"elf":elf,"scheduler":scheduler}[name](s,work)
        hist=s.call("History")
        assert hist["items"][0]["revision"]==s.rev
        first=hist["items"][-1]["revision"]
        diff=s.call("Diff",fromRevision=first,toRevision=s.rev,limit=10)
        assert diff["total"]>0 and len(diff["items"])<=10
        s.call("Verify")
        build=load(Path(str(s.directory/"program")+".manifest.json"))
        observed=control(name,s.directory/"program",work,load(EVIDENCE/f"r{release}-build-manifest.json"))
        assert build["artifactHash"]==sha(s.directory/"program")
        prod=s.directory
        files={"program":(prod/"program").read_bytes(),"program.manifest.json":canonical(build)}
        for f in (prod/"program.build").iterdir():
            files["program.build/"+f.name]=f.read_bytes()
        for f in (prod/"source").iterdir():
            files["source/"+f.name]=f.read_bytes()
        OUT.mkdir(parents=True,exist_ok=True)
        write_archive(OUT/(name+".zip"),{name+"/"+k:v for k,v in files.items()})
        evidence={"project":name,"initial":first,"revision":s.rev,"source":source,"sourceHash":build["sourceHash"],
                  "buildID":build["buildID"],"elf":build["artifactHash"],"observed":observed,
                  "operations":s.events,"changes":s.transactions,"history":hist["items"],"diffSummary":diff["summary"],
                  "qualification":result,"test":sha(Path(__file__))}
        (OUT/(name+".json")).write_bytes(canonical(evidence)+b"\n")
        print(name,"accepted",build["artifactHash"],flush=True)


def assemble():
    products={name:load(OUT/(name+".json")) for name in PROJECTS}
    files={}
    for name,p in products.items():
        assert p["test"]==sha(Path(__file__)) and p["project"]==name
        with ZipFile(OUT/(name+".zip")) as archive:
            assert digest(archive.read(name+"/program"))==p["elf"]
            for k in archive.namelist():
                if k!="SHA256SUMS":
                    files[k]=archive.read(k)
    write_archive(EVIDENCE/"r17-products.zip",files)
    manifest={"format":"AURA.StructuralQualification/1","baseline":BASELINE,"products":products,
              "test":sha(Path(__file__)),"archive":sha(EVIDENCE/"r17-products.zip"),"status":"Accepted"}
    (EVIDENCE/"r17-build-manifest.json").write_bytes(canonical(manifest)+b"\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case",choices=list(PROJECTS))
    parser.add_argument("--assemble",action="store_true")
    args=parser.parse_args()
    if args.case:
        qualify(args.case)
    else:
        if not args.assemble:
            with ThreadPoolExecutor(max_workers=3) as pool:
                list(pool.map(qualify,PROJECTS))
        assemble()
