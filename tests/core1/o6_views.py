"""Measure R17 reads and test the scope of reusable Q8 projections."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from types import ModuleType
from tempfile import TemporaryDirectory
from time import monotonic_ns
from unittest.mock import patch

from allocation_package import canonical, digest
from r16_suite import ROOT


OUT = ROOT/"evidence/optimization"


def save(name,row):
    (OUT/("o6-"+name+".json")).write_bytes(canonical(row)+b"\n")


def run_cli(store,revision,action,expected="Accepted",**options):
    req={"action":action,"revision":revision,**options}
    start=monotonic_ns()
    p=subprocess.run(["sh",ROOT/"aura-ai","--workspace",store],input=canonical(req),capture_output=True,timeout=60)
    elapsed=monotonic_ns()-start
    result=json.loads(p.stdout)
    assert not p.stderr and result["status"]==expected and p.returncode==int(expected!="Accepted"),result
    stats={"action":action,"requestBytes":len(canonical(req)),"stdoutBytes":len(p.stdout),"wallNs":elapsed}
    return result,stats


def profile_reads(store,variant):
    sys.path.insert(0,str(ROOT/"native/core1-compiler"))
    import ai_cli
    import ai_workspace
    rev=ai_workspace.head(store)
    find,_=run_cli(store,rev,"Query",kind="function",name="sumValues",fields=["id"])
    target,=find["result"]["items"]
    calls,_=run_cli(store,rev,"Query",relation="calls",id=target["id"],fields=["id","definition"])
    call,=calls["result"]["items"]
    reports={}
    for label,params in (("full",{}),("field",{"fields":["definition"]}),
                         ("indexPart",{"part":["definition"]}),("sourcePart",{"part":["source",1]})):
        options={"id":call["id"],**params}
        wire,stats=run_cli(store,rev,"Get",**options)
        sources=Counter()
        open_file=Path.open
        def count_source(path,*args,**kwargs):
            stream=open_file(path,*args,**kwargs)
            if path.suffix==".cj1" and stream.readable():
                read,readinto=stream.read,stream.readinto
                def read_bytes(*args):
                    chunk=read(*args)
                    sources[path.name]+=len(chunk)
                    return chunk
                def read_buffer(buffer):
                    count=readinto(buffer)
                    sources[path.name]+=count or 0
                    return count
                stream.read=read_bytes
                stream.readinto=read_buffer
            return stream
        with patch.object(ai_workspace,"read_sources",wraps=ai_workspace.read_sources) as reads, \
             patch.object(Path,"open",count_source):
            _,result=ai_cli.dispatch(store,{"revision":rev,"action":"Get",**options},"get")
        assert wire["result"]==result
        item=result["item"]
        assert (item["value"] if "part" in params else item["definition"])==(
            "sumValues" if label=="sourcePart" else call["definition"])
        reports[label]={**stats,"readSourcesCalls":reads.call_count,"cj1Bytes":dict(sources),"projection":sorted(item),
                        "value":item.get("value",item.get("definition"))}
    save("get-"+variant,{"revision":rev,"operation":call["id"],"probes":reports})
    print("Verified four Get projections",variant,flush=True)


def cross_revision(store):
    from_revision=(store/"current/revision.json").read_bytes()
    rid="sha256:"+(store/"current").resolve().name
    base=json.loads(from_revision)["parent"]
    assert base
    reads=[]
    def get(rev,action,**req):
        result,stats=run_cli(store,rev,action,**req)
        reads.append(stats)
        return result["result"]
    fields=["id","name","bodyHash","interfaceHash"]
    def functions(rev):
        view=get(rev,"Inspect",kind="function",fields=fields,limit=1000)
        assert view["nextCursor"] is None
        return view["project"],{r["name"]:r for r in view["items"]}
    proj,old=functions(base)
    new_proj,new=functions(rid)
    assert proj==new_proj and old["encode"]==new["encode"]
    assert old["main"]["id"]==new["main"]["id"] and old["main"]["bodyHash"]!=new["main"]["bodyHash"]
    uid=old["encode"]["id"]
    # Only raw source values can use this body fingerprint. Pages containing
    # occurrence IDs or continuation cursors depend on the revision as well.
    part=["source","body"]
    def body(rev):
        item=get(rev,"Get",id=uid,part=part,limit=16)["item"]
        assert item["nextCursor"] is None and item["items"]==[{"key":0,"value":["return","v.n"]}]
        return item["items"]
    saved=body(base)
    get_bytes=reads[-1]["stdoutBytes"]
    actual=body(rid)
    assert saved==actual
    # Same target ID and type declaration can acquire new clients.
    type_id=get(base,"Query",kind="type",name="Value",fields=["id"])["items"][0]["id"]
    graph=[]
    for rev in (base,rid):
        view=get(rev,"Query",relation="references",id=type_id,fields=["id"],limit=1000)
        assert view["nextCursor"] is None
        graph.append(sorted(canonical(r).decode() for r in view["items"]))
    assert graph[0]!=graph[1]
    old_cursor=get(base,"Inspect",kind="function",fields=fields,limit=1)["nextCursor"]
    refused,stats=run_cli(store,rid,"Inspect","Rejected",kind="function",fields=fields,limit=1,cursor=old_cursor)
    assert refused["diagnostics"][0]["code"]=="StaleID"
    reads.append(stats)
    # Measure only the existing traversal on an already decoded graph; CLI
    # startup, index authentication and wire serialization are separate costs.
    sys.path.insert(0,str(ROOT/"native/core1-compiler"))
    import ai_cli  # Initialize the normal compiler import paths.
    from ai_query import closure
    from ai_workspace import Revision
    index=Revision(store,rid).index
    walks={}
    for relation,reverse in (("dependencies",False),("dependents",True)):
        live=get(rid,"Query",id=type_id,relation=relation,depth=3,fields=["id"],limit=1000)
        assert live["nextCursor"] is None
        expected=[(r["id"],r["distance"]) for r in live["items"]]
        assert closure(index,type_id,reverse,3)==expected
        samples=[]
        for _ in range(5):
            start=monotonic_ns()
            value=closure(index,type_id,reverse,3)
            samples.append(monotonic_ns()-start)
            assert value==expected
        walks[relation]={"edgesIndexedPerCall":len(index["edges"]),"returned":len(expected),"depth":3,
                         "inMemoryWallNs":samples}
    result={"workspace":proj,"base":base,"edited":rid,"unchanged":old["encode"],"sourcePart":part,
            "valueHash":digest(canonical(actual)),"unchangedBodyResponseBytes":get_bytes,
            "changedBody":[old["main"]["bodyHash"],new["main"]["bodyHash"]],
            "sameTypeId":type_id,"incomingReferences":[len(v) for v in graph],"cursorAfterEdit":"StaleID",
            "requestCounts":dict(Counter(r["action"] for r in reads)),"requests":reads,"graph":walks}
    save("projections",result)
    print("Verified unchanged raw body, changed body, changed incoming edges and stale cursor")


def view_integrity(store):
    """Test projection boundaries in a disposable, restored seed."""
    from contextlib import contextmanager
    @contextmanager
    def altered(path):
        original=path.read_bytes()
        try:
            path.write_bytes(original+b" ")
            yield
        finally:
            path.write_bytes(original)
    target=json.loads((OUT/"o6-get-base.json").read_bytes())
    rev,uid=target["revision"],target["operation"]
    caller=target["probes"]["field"]["value"]
    def get(**req):
        return run_cli(store,rev,"Get",**req)[0]["result"]["item"]
    def failure(action,code,**req):
        error=run_cli(store,rev,action,"Rejected",**req)[0]["diagnostics"][0]
        assert error["code"]==code,error
        return error["code"]
    full=get(id=uid)
    assert full==get(id=uid,fields=None)
    first=get(id=caller,body=True,fields=["id"],limit=1)["body"]
    second=get(id=caller,body=True,fields=["id"],limit=1,cursor=first["nextCursor"])["body"]
    assert first["nextCursor"] and first["items"][0]["id"]!=second["items"][0]["id"]
    cases={}
    with altered(store/"current/source/group-u64-values.cj1"):
        assert get(id=uid,part=["definition"])["value"]==caller
        cases["source"]=failure("Get","RevisionConflict",id=uid,part=["source",1])
        cases["operands"]=failure("Get","RevisionConflict",id=uid,fields=["operands"])
        cases["body"]=failure("Get","RevisionConflict",id=caller,body=True)
        cases["verify"]=failure("Verify","RevisionConflict")
    with altered(store/"current/index.json"):
        cases["index"]=failure("Get","VerificationFailed",id=uid,part=["definition"])
    assert get(id=uid)==full
    save("view-integrity",{"revision":rev,"operation":uid,"refusals":cases,
                           "nullFieldsEqualDefault":True,"bodyPagesDistinct":True})
    print("Verified index, source, operand and paged body read boundaries")


def paired_reads(store):
    """Isolate the two real dispatchers; each call still opens a fresh Revision."""
    sys.path.insert(0,str(ROOT/"native/core1-compiler"))
    import ai_cli
    import ai_query
    from ai_workspace import head
    base="3b5b941e8a1b80082f49373e765c8ee4aa7c0248"
    def old_module(name):
        path="native/core1-compiler/"+name+".py"
        source=subprocess.check_output(["git","show",base+":"+path],cwd=ROOT)
        module=ModuleType("o6_baseline_"+name)
        exec(compile(source,path,"exec"),module.__dict__)
        return module
    old_cli=old_module("ai_cli")
    old_query=old_module("ai_query")
    target=json.loads((OUT/"o6-get-base.json").read_bytes())
    revision=head(store)
    assert target["revision"]==revision
    request={"action":"Get","revision":revision,"id":target["operation"],"part":["definition"]}
    def run(version):
        cli,query=(old_cli,old_query) if version=="base" else (ai_cli,ai_query)
        with patch.dict(sys.modules,{"ai_query":query}):
            begin=monotonic_ns()
            result=cli.dispatch(store,request,"get")
            elapsed=monotonic_ns()-begin
        assert result[0]==revision and result[1]["item"]["value"]==target["probes"]["indexPart"]["value"]
        return result,elapsed
    expected,_=run("base")
    assert run("candidate")[0]==expected
    results=[]
    for first,second in (("base","base"),("base","base"),("base","candidate"),("candidate","base"),
                         ("base","candidate"),("candidate","base")):
        a,first_ns=run(first)
        b,second_ns=run(second)
        assert a==b==expected
        results.append({"order":[first,second],"wallNs":[first_ns,second_ns]})
    save("get-pairs",{"revision":revision,"request":request,"resultHash":digest(canonical(expected)),
                      "pairs":results,"scope":"in-process dispatch; fresh revision and authenticated index each call"})
    print("Verified paired Get(part) and identical results")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("base","candidate","projections","pairs","integrity"))
    parser.add_argument("workspace",type=Path)
    args=parser.parse_args()
    with TemporaryDirectory(prefix="aura-o6-views-") as tmp:
        store=args.workspace
        if store.is_file():
            with tarfile.open(store,"r:gz") as backup:
                backup.extractall(tmp,filter="data")
            store,=[p.parent for p in Path(tmp).rglob(".aura-structural-v1")]
        if args.action=="projections":
            cross_revision(store)
        elif args.action=="pairs":
            paired_reads(store)
        elif args.action=="integrity":
            if not args.workspace.is_file():
                parser.error("integrity requires a disposable seed archive")
            view_integrity(store)
        else:
            profile_reads(store,args.action)
